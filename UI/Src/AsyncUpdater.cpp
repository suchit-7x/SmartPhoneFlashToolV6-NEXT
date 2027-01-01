#ifdef UNICODE
#undef UNICODE
// using ShellExecuteExA to startup and forward paramters for SP_Updater.exe program written by python.
#include <Windows.h>
#define UNICODE
#endif

#include "AsyncUpdater.h"
#include <QRunnable>
#include <QThreadPool>
#include <QDir>
#include <QStringList>
#include <QApplication>
#include <QTextStream>
#include <QSettings>
#include <algorithm>
#include <QDebug>
#include <QFuture>
#include <QtConcurrentRun>
#include <functional>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QStandardPaths>
#include <QProcess>

#include "../../Utility/version.h"
#include "../../Utility/FileUtils.h"
#include "../../Host/Inc/RuntimeMemory.h"
#include "../../Utility/Utils.h"
#include "../../Utility/IniItem.h"
#include "../../Logger/Log.h"

#define SETTINGS_GROUP_UPDATER      "Updater"
#define SETTINGS_KEY_SKIPPED_VER    "SkippedVersion"
#define APPLY_MARKER_FILE           "apply.flag"
#define APPLIER_EXE                 "SP_V6_Updater.exe"

// Name used by the release workflow for the runtime package.
#define RELEASE_ASSET_SUFFIX        "_NEXT_"

using namespace std::placeholders;

namespace {

QString sha256OfFile(const QString &path)
{
    return GitHubRelease::fileSha256(path);
}

QString humanSize(qint64 bytes)
{
    if (bytes <= 0) {
        return QStringLiteral("unknown size");
    }
    if (bytes < 1024) {
        return QStringLiteral("%1 B").arg(bytes);
    }
    if (bytes < 1024 * 1024) {
        return QStringLiteral("%1 KiB").arg(bytes / 1024);
    }
    return QStringLiteral("%1 MiB").arg(bytes / (1024 * 1024));
}

QString ReadTextFile(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return QString();
    }
    return QString::fromUtf8(file.readAll()).trimmed();
}

} // namespace

class CheckUpdateRunnable : public QRunnable
{
public:
    CheckUpdateRunnable(AsyncUpdater *updater):updater_(updater)
    {

    }

    ~CheckUpdateRunnable()
    {

    }

    virtual void run();

private:
    AsyncUpdater *updater_;
};

void CheckUpdateRunnable::run()
{
    updater_->CheckUpdate();
    updater_->CheckFinish();
}

class UpdateRunnable:public QRunnable
{
public:
    UpdateRunnable(AsyncUpdater *updater):updater_(updater)
    {

    }

    ~UpdateRunnable()
    {

    }

    virtual void run();

    AsyncUpdater *updater_;
};

void UpdateRunnable::run()
{
    updater_->UpdateTool();
}

void AsyncUpdater::parserUpdateInfo()
{
    IniItem item(QStringLiteral("update.ini"), QStringLiteral("Exe Info"), QStringLiteral("path"));
    m_release_folder = item.GetStringValue().toStdString();
    item.SetItemName(QStringLiteral("name"));
    m_updater_exe = item.GetStringValue().toStdString();
    item.SetItemName(QStringLiteral("releaseNote"));
    m_release_note_file = item.GetStringValue().toStdString();
    item.SetItemName(QStringLiteral("ToolName"));
    m_tool_name = item.GetStringValue().toStdString();

    item.SetSectionName(QStringLiteral("BRING UP"));
    item.SetItemName(QStringLiteral("currentVersion"));
    m_current_version = item.GetStringValue().toStdString();

    // GitHub release configuration. Absent keys fall back to the compiled-in
    // defaults, so an unmodified vendor update.ini still works.
    QSettings settings(ABS_PATH_C("update.ini"), QSettings::IniFormat);
    settings.beginGroup(QStringLiteral("GitHub"));
    const QString repo = settings.value(QStringLiteral("repo")).toString().trimmed();
    if (!repo.isEmpty()) {
        GitHubRelease::setRepo(repo);
    }
    settings.endGroup();
}

AsyncUpdater::AsyncUpdater(QObject *parent):
    QObject(parent),
    m_has_new_version(false),
    m_asset_size(0),
    m_worker_thread(NULL)
{
    parserUpdateInfo();
}

AsyncUpdater::~AsyncUpdater()
{
    if (m_worker_thread) {
        m_worker_thread->quit();
        m_worker_thread->wait(5000);
        delete m_worker_thread;
        m_worker_thread = NULL;
    }
}

void AsyncUpdater::AsyncUpdateTool()
{
    QRunnable *task = new UpdateRunnable(this);
    QThreadPool::globalInstance()->start(task);
}

void AsyncUpdater::UpdateTool()
{
    QString error;

    if (!EnsurePackageDownloaded(&error)) {
        LOGE("update package download failed: %s", qPrintable(error));
        emit signal_update_failed(download_failed);
        return;
    }

    QString staging;
    if (!ExtractPackage(&staging, &error)) {
        LOGE("update package extraction failed: %s", qPrintable(error));
        emit signal_update_failed(extract_failed);
        return;
    }

    if (!LaunchApplier(staging, &error)) {
        LOGE("update applier launch failed: %s", qPrintable(error));
        emit signal_update_failed(start_update_exe_fail);
        return;
    }

    emit signal_update_finish();

    // The applier replaces this executable, so stop before it swaps files.
    QApplication::exit(0);
}

void AsyncUpdater::CheckAsyncNewVersion()
{
    future = QtConcurrent::run([this]() { this->CheckUpdate(); this->CheckFinish(); });
}

void AsyncUpdater::waitForFinished()
{
    future.waitForFinished();
}

void AsyncUpdater::CheckUpdate()
{
    m_has_new_version = false;

    // Baseline is the release tag of the installed build, never the vendor
    // tool version: release tags (V1.0, V1.1, ...) and tool versions
    // (6.2228.00) live on different scales and must not be compared.
    // Precedence: tag recorded by the applier, then update.ini.
    QString current = installedTag();
    if (current.isEmpty()) {
        current = QString::fromStdString(m_current_version).trimmed();
    }

    if (current.isEmpty()) {
        LOG("update check: no installed release tag recorded, skipping comparison");
        return;
    }

    current = GitHubRelease::normalizeVersion(current);

    GitHubRelease::Release rel;
    QString error;
    // Empty owner/repo means "use the configured repo" (update.ini [GitHub] repo,
    // otherwise the compiled-in default).
    if (!GitHubRelease::fetchLatest(QString(), &rel, &error)) {
        if (error.isEmpty()) {
            LOG("update check: no published release to compare against");
        } else {
            LOGE("update check failed: %s", qPrintable(error));
        }
        return;
    }

    const QString latest = GitHubRelease::normalizeVersion(rel.tag_name);
    if (latest.isEmpty()) {
        LOG("update check: release tag %s has no numeric version", qPrintable(rel.tag_name));
        return;
    }

    LOG("update check: current=%s latest=%s (tag %s)",
        qPrintable(current), qPrintable(latest), qPrintable(rel.tag_name));

    if (!current.isEmpty() && GitHubRelease::compareVersions(latest, current) <= 0) {
        return;
    }

    // Do not re-offer a version the user explicitly postponed.
    const QString skipped = skippedVersion();
    if (!skipped.isEmpty() && GitHubRelease::compareVersions(latest, skipped) <= 0) {
        LOG("update check: %s already postponed by user", qPrintable(latest));
        return;
    }

    m_release = rel;
    m_new_version = latest;

    if (!SelectAsset()) {
        LOG("update check: release %s has no suitable package asset", qPrintable(rel.tag_name));
        m_release = GitHubRelease::Release();
        return;
    }

    ConstructReleaseNotesFromBody(rel.body);

    m_has_new_version = true;
}

QString AsyncUpdater::installedTag()
{
    // The applier records the tag it installed next to the executable. Fall back
    // to update.ini, then to the tag of the first published release so a fresh
    // copy of the current build does not offer itself.
    QString tag = ReadTextFile(QDir(QString::fromStdString(FileUtils::GetAppDirectory()))
                               .filePath(QStringLiteral("installed_release.txt")));

    if (tag.isEmpty()) {
        tag = QSettings(ABS_PATH_C("update.ini"), QSettings::IniFormat)
                .value(QStringLiteral("GitHub/installedRelease")).toString().trimmed();
    }

    if (tag.isEmpty()) {
        tag = QStringLiteral("V1.0");
    }

    return tag;
}

void AsyncUpdater::setInstalledTag(const QString &tag)
{
    const QString path = QDir::fromNativeSeparators(
                QString::fromStdString(FileUtils::GetAppDirectory()))
            + QStringLiteral("/installed_release.txt");

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        LOG("update: cannot record installed release tag in %s", qPrintable(path));
        return;
    }
    file.write(tag.toUtf8() + '\n');
    file.close();

    QSettings settings(ABS_PATH_C("update.ini"), QSettings::IniFormat);
    settings.setValue(QStringLiteral("GitHub/installedRelease"), tag);
    settings.sync();
}

void AsyncUpdater::ConstructReleaseNotes(const QJsonObject &jsonObject)
{
    // Legacy per-version Release.json layout, kept for the local-folder fallback
    // and for callers that still hand a JSON object over.
    QString tool_version = jsonObject[QStringLiteral("Version")].toString();
    if(!tool_version.isEmpty()){
        m_release_notes = QStringLiteral("Tool version: \n    ")  + tool_version + QStringLiteral("\n\n");
    }

    QJsonArray new_featureList = jsonObject[QStringLiteral("New-Features/Enhancements")].toArray();

    if (new_featureList.count() > 0) {
        m_release_notes += QStringLiteral("New-Features/Enhancements");
        m_release_notes += QStringLiteral("\n");
        foreach(auto feature, new_featureList){
            m_release_notes += QStringLiteral("   ") + feature.toString() + QStringLiteral("\n\n");
        }
    }

    QJsonArray bug_fixedList = jsonObject[QStringLiteral("Bug-Fixed")].toArray();

    if(bug_fixedList.count() > 0){
        m_release_notes += QStringLiteral("Bug-Fixed");
        m_release_notes += QStringLiteral("\n");

        foreach(auto bug, bug_fixedList){
            m_release_notes += QStringLiteral("   ") + bug.toString() + QStringLiteral("\n\n");
        }
    }
}

void AsyncUpdater::ConstructReleaseNotesFromBody(const QString &body)
{
    m_release_notes.clear();

    m_release_notes += QStringLiteral("Version: ");
    m_release_notes += m_release.tag_name;
    m_release_notes += QStringLiteral("\n\n");

    QString text = body;
    text.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));

    if (!text.trimmed().isEmpty()) {
        m_release_notes += text.trimmed();
        m_release_notes += QStringLiteral("\n");
    }

    m_release_notes += QStringLiteral("\nPackage: ");
    m_release_notes += m_asset_name;
    m_release_notes += QStringLiteral(" (");
    m_release_notes += humanSize(m_asset_size);
    m_release_notes += QStringLiteral(")\n");

    if (!m_asset_sha256.isEmpty()) {
        m_release_notes += QStringLiteral("SHA-256: ");
        m_release_notes += m_asset_sha256;
        m_release_notes += QStringLiteral("\n");
    }
}

bool AsyncUpdater::SelectAsset()
{
    m_asset_name.clear();
    m_asset_url.clear();
    m_asset_sha256.clear();
    m_asset_size = 0;

    if (m_release.assets.isEmpty()) {
        return false;
    }

    // Preferred: the runtime package produced by the release workflow.
    QList<GitHubRelease::Asset> candidates;
    for (int i = 0; i < m_release.assets.size(); ++i) {
        const GitHubRelease::Asset &asset = m_release.assets.at(i);
        if (!asset.name.endsWith(QStringLiteral(".zip"), Qt::CaseInsensitive)) {
            continue;
        }
        if (asset.name.contains(QStringLiteral("sha256"), Qt::CaseInsensitive)
            || asset.name.contains(QStringLiteral("checksum"), Qt::CaseInsensitive)) {
            continue;
        }
        candidates.append(asset);
    }

    if (candidates.isEmpty()) {
        return false;
    }

    GitHubRelease::Asset chosen;
    for (int i = 0; i < candidates.size(); ++i) {
        if (candidates.at(i).name.contains(QStringLiteral(RELEASE_ASSET_SUFFIX), Qt::CaseInsensitive)) {
            chosen = candidates.at(i);
            break;
        }
    }

    if (chosen.name.isEmpty()) {
        chosen = candidates.first();
    }

    m_asset_name   = chosen.name;
    m_asset_url    = chosen.download_url;
    m_asset_sha256 = chosen.sha256;
    m_asset_size   = chosen.size;

    return !m_asset_url.isEmpty();
}

QString AsyncUpdater::skippedVersion()
{
    QSettings settings(ABS_PATH_C("option.ini"), QSettings::IniFormat);
    settings.beginGroup(QStringLiteral(SETTINGS_GROUP_UPDATER));
    const QString value = settings.value(QStringLiteral(SETTINGS_KEY_SKIPPED_VER)).toString();
    settings.endGroup();
    return value.trimmed();
}

void AsyncUpdater::setSkippedVersion(const QString &version)
{
    QSettings settings(ABS_PATH_C("option.ini"), QSettings::IniFormat);
    settings.beginGroup(QStringLiteral(SETTINGS_GROUP_UPDATER));
    settings.setValue(QStringLiteral(SETTINGS_KEY_SKIPPED_VER), version);
    settings.endGroup();
    settings.sync();
}

void AsyncUpdater::clearSkippedVersion()
{
    QSettings settings(ABS_PATH_C("option.ini"), QSettings::IniFormat);
    settings.beginGroup(QStringLiteral(SETTINGS_GROUP_UPDATER));
    settings.remove(QStringLiteral(SETTINGS_KEY_SKIPPED_VER));
    settings.endGroup();
    settings.sync();
}

bool AsyncUpdater::EnsurePackageDownloaded(QString *error_out)
{
    if (m_asset_url.isEmpty()) {
        if (error_out) *error_out = QStringLiteral("no release asset selected");
        return false;
    }

    const QString cache_dir = QDir::fromNativeSeparators(
                QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
    QDir().mkpath(cache_dir);

    const QString target = QDir(cache_dir).filePath(m_asset_name);

    // Reuse an already verified download.
    if (FileUtils::IsFileExist(target.toStdString())) {
        if (m_asset_sha256.isEmpty()) {
            m_local_zip = target;
            return true;
        }
        if (sha256OfFile(target).compare(m_asset_sha256, Qt::CaseInsensitive) == 0) {
            LOG("update: reusing verified package %s", qPrintable(target));
            m_local_zip = target;
            return true;
        }
        LOG("update: cached package failed checksum, re-downloading");
        QFile::remove(target);
    }

    LOG("update: downloading %s -> %s", qPrintable(m_asset_url), qPrintable(target));

    QString download_error;
    if (!GitHubRelease::downloadToFile(m_asset_url, target, &download_error, 10 * 60 * 1000)) {
        if (error_out) *error_out = download_error;
        return false;
    }

    if (!m_asset_sha256.isEmpty()) {
        const QString actual = sha256OfFile(target);
        if (actual.compare(m_asset_sha256, Qt::CaseInsensitive) != 0) {
            QFile::remove(target);
            if (error_out) {
                *error_out = QStringLiteral("checksum mismatch: expected %1, got %2")
                        .arg(m_asset_sha256, actual);
            }
            return false;
        }
        LOG("update: package checksum verified (%s)", qPrintable(m_asset_sha256));
    } else {
        LOG("update: release asset exposes no digest, skipping checksum verification");
    }

    m_local_zip = target;
    return true;
}

bool AsyncUpdater::ExtractPackage(QString *staging_dir_out, QString *error_out)
{
    if (error_out) error_out->clear();

    if (m_local_zip.isEmpty() || !FileUtils::IsFileExist(m_local_zip.toStdString())) {
        if (error_out) *error_out = QStringLiteral("package %1 missing").arg(m_local_zip);
        return false;
    }

    const QString staging = QDir(QDir::tempPath())
            .filePath(QStringLiteral("spft6_update_staging_%1")
                      .arg(QCoreApplication::applicationPid()));
    QDir staging_dir(staging);
    if (staging_dir.exists() && !staging_dir.removeRecursively()) {
        if (error_out) *error_out = QStringLiteral("cannot clear %1").arg(staging);
        return false;
    }
    if (!QDir().mkpath(staging)) {
        if (error_out) *error_out = QStringLiteral("cannot create %1").arg(staging);
        return false;
    }

    // tar.exe ships with Windows 10 1803 and later and handles zip archives.
    const QString tar = QDir(QDir::fromNativeSeparators(
                qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"))))
            .filePath(QStringLiteral("System32\\tar.exe"));

    QStringList arguments;
    arguments << QStringLiteral("-xf")
              << QDir::toNativeSeparators(m_local_zip)
              << QStringLiteral("-C")
              << QDir::toNativeSeparators(staging);

    QProcess process;
    process.setProgram(tar);
    process.setArguments(arguments);
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.start();

    if (!process.waitForStarted(15000)) {
        if (error_out) *error_out = QStringLiteral("cannot start %1").arg(tar);
        return false;
    }

    if (!process.waitForFinished(10 * 60 * 1000)) {
        process.kill();
        process.waitForFinished(5000);
        if (error_out) *error_out = QStringLiteral("extraction timed out");
        return false;
    }

    const QString output = QString::fromLocal8Bit(process.readAll()).trimmed();

    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        if (error_out) {
            *error_out = QStringLiteral("%1 exited with %2: %3")
                    .arg(tar).arg(process.exitCode()).arg(output);
        }
        return false;
    }

    // The archive must at least carry the tool executable.
    const QString staged_exe = QDir(staging).filePath(QStringLiteral("SPFlashToolV6.exe"));
    if (!FileUtils::IsFileExist(staged_exe.toStdString())) {
        if (error_out) *error_out = QStringLiteral("package does not contain SPFlashToolV6.exe");
        return false;
    }

    QFile marker(QDir(staging).filePath(QStringLiteral(APPLY_MARKER_FILE)));
    if (marker.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        marker.write(QStringLiteral("%1\n").arg(m_release.tag_name).toUtf8());
        marker.close();
    }

    // Record the release being installed so the next launch compares against
    // the right baseline. robocopy copies it along with the package.
    QFile installed(QDir(staging).filePath(QStringLiteral("installed_release.txt")));
    if (installed.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        installed.write(m_release.tag_name.toUtf8() + '\n');
        installed.close();
    }

    m_staging_dir = staging;
    if (staging_dir_out) *staging_dir_out = staging;

    return true;
}

bool AsyncUpdater::IsDirectoryWritable(const QString &dir)
{
    const QString probe = QDir(dir).filePath(
                QStringLiteral(".spft6_write_test_%1").arg(QCoreApplication::applicationPid()));
    QFile file(probe);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    file.close();
    file.remove();
    return true;
}

bool AsyncUpdater::LaunchApplier(const QString &staging_dir, QString *error_out)
{
    if (error_out) error_out->clear();

    const QString app_dir = QDir::fromNativeSeparators(
                QString::fromStdString(FileUtils::GetAppDirectory()));

    if (!IsDirectoryWritable(app_dir)) {
        if (error_out) {
            *error_out = QStringLiteral("%1 is not writable; install the tool in a "
                                        "user-writable folder to use in-place updates")
                    .arg(app_dir);
        }
        return false;
    }

    // The vendor applier (SP_V6_Updater.exe) is a bundled Python program whose
    // argument contract is not documented, so the installer script below does
    // the replace itself: wait for this process to exit, mirror the staged
    // package over the install directory, restart the tool.
    const QString script = QDir(QDir::tempPath())
            .filePath(QStringLiteral("spft6_apply_%1.cmd")
                      .arg(QCoreApplication::applicationPid()));

    QFile file(script);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        if (error_out) *error_out = QStringLiteral("cannot write %1").arg(script);
        return false;
    }

    const QString staged = QDir::toNativeSeparators(staging_dir);
    const QString target = QDir::toNativeSeparators(app_dir);
    const QString exe_name = QStringLiteral("SPFlashToolV6.exe");

    QString batch;
    batch += QStringLiteral("@echo off\r\n");
    batch += QStringLiteral("setlocal\r\n");
    batch += QStringLiteral("set \"STAGED=%1\"\r\n").arg(staged);
    batch += QStringLiteral("set \"TARGET=%1\"\r\n").arg(target);
    batch += QStringLiteral("set \"PID_WAIT=%1\"\r\n")
            .arg(QCoreApplication::applicationPid());

    // Wait for the running tool to release its file handles.
    batch += QStringLiteral(":wait_exit\r\n");
    batch += QStringLiteral("tasklist /FI \"PID eq %PID_WAIT%\" 2>nul | "
                            "find /I \"%PID_WAIT%\" >nul\r\n");
    batch += QStringLiteral("if not errorlevel 1 (\r\n");
    batch += QStringLiteral("  ping -n 2 127.0.0.1 >nul\r\n");
    batch += QStringLiteral("  goto wait_exit\r\n");
    batch += QStringLiteral(")\r\n");

    // Mirror the package. Keep the user's own settings and logs.
    batch += QStringLiteral("robocopy \"%STAGED%\" \"%TARGET%\" /E /R:2 /W:1 "
                            "/XF option.ini update.ini *.log SP_FT_V6_Dump*\r\n");
    batch += QStringLiteral("set RC=%ERRORLEVEL%\r\n");

    batch += QStringLiteral("if %RC% GEQ 8 (\r\n");
    batch += QStringLiteral("  echo Update failed, robocopy exit code %RC%.\r\n");
    batch += QStringLiteral("  pause\r\n");
    batch += QStringLiteral("  exit /b %RC%\r\n");
    batch += QStringLiteral(")\r\n");

    batch += QStringLiteral("start \"\" \"%TARGET%\\%1\"\r\n").arg(exe_name);
    batch += QStringLiteral("del \"%~f0\"\r\n");
    batch += QStringLiteral("exit /b 0\r\n");

    file.write(batch.toLocal8Bit());
    file.close();

    const QString cmd_exe = QDir::fromNativeSeparators(
                qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows")))
            + QStringLiteral("/System32/cmd.exe");

    // Detached so the applier survives this process exiting.
    const bool started = QProcess::startDetached(cmd_exe,
                            QStringList() << QStringLiteral("/c") << script);

    if (!started) {
        QFile::remove(script);
        if (error_out) *error_out = QStringLiteral("cannot start %1").arg(cmd_exe);
        return false;
    }

    LOG("update: staged %s -> %s, applier %s",
        qPrintable(staging_dir), qPrintable(app_dir), qPrintable(script));

    return true;
}

bool AsyncUpdater::RunAsAdmin(const QString &appName, const QStringList &paramterList) const
{
    QString paramters_arg;
    for (int i = 0; i < paramterList.size(); ++i) {
        paramters_arg += QString("\"%1\"").arg(paramterList[i]);
        if (i != paramterList.size() - 1) {
            paramters_arg += QStringLiteral(" ");
        }
    }

    paramters_arg = QDir::toNativeSeparators(paramters_arg);
    LOG("paramter argument: %s", paramters_arg.toStdString().c_str());

    SHELLEXECUTEINFO execinfo;
    memset(&execinfo, 0, sizeof(execinfo));
    execinfo.lpFile         = appName.toStdString().c_str();
    execinfo.cbSize         = sizeof(execinfo);
    execinfo.lpVerb         = TEXT("runas");
    execinfo.fMask          = SEE_MASK_NO_CONSOLE;
    execinfo.nShow          = SW_SHOWDEFAULT;
    execinfo.lpParameters   = paramters_arg.toStdString().c_str();

    BOOL bSuccess = ShellExecuteEx(&execinfo);
    if (!bSuccess) {
        LOG("ShellExecuteEx error code: %d", GetLastError());
    }
    return static_cast<bool>(bSuccess);
}

void AsyncUpdater::ReadReleaseNotes(const std::string &path)
{
    QJsonObject jsonObject;

    if (!parseJsonFile(path, jsonObject)) {
        m_has_new_version = false;
        return ;
    }

    ConstructReleaseNotes(jsonObject);

    std::string curr_releaseFilePath = ABS_PATH_C("Release.json");
    QJsonObject currJsonObject;

    parseJsonFile(curr_releaseFilePath, currJsonObject);

    QJsonObject limitations = currJsonObject[QStringLiteral("Limitations")].toObject();

    QString bringup_chip = limitations[QStringLiteral("Bringup")].toString();

    QJsonArray platforms = jsonObject[QStringLiteral("Support-Platforms")].toArray();

    if(!bringup_chip.isEmpty() && !platforms.contains(bringup_chip))
        m_has_new_version = false;

    bool tempVersion_update = limitations[QStringLiteral("Update")].toBool();
    if(!tempVersion_update)
        m_has_new_version = false;
}

bool AsyncUpdater::parseJsonFile(const std::string &json_file, QJsonObject &jsonObject) const
{
    const QString json_file_name(json_file.c_str());
    QString error_msg;
    if (!FileUtils::validFile(json_file_name, error_msg)) {
        LOG(qPrintable(error_msg));
        return false;
    }
    QFile file(json_file_name);
    if (!file.open(QFile::ReadOnly | QFile::Text)) {
        LOG("open json file failed: %s", qPrintable(json_file_name));
        return false;
    }
    QByteArray json = file.readAll();

    QJsonParseError parse_error;
    QJsonDocument json_doc = QJsonDocument::fromJson(json, &parse_error);
    if (parse_error.error != QJsonParseError::NoError) {
        LOG("parse json file error[%s].", qPrintable(parse_error.errorString()));
        return false;
    }

    assert(json_doc.isObject());
    jsonObject = json_doc.object();
    return true;
}

void AsyncUpdater::GetAllVersions(std::vector<std::string> &versions)
{
    // Legacy network-share layout, retained so a local mirror keeps working.
    QDir dir(QString::fromStdString(m_release_folder));
    if(!dir.exists())
        return;

    dir.setFilter(QDir::Dirs);
    QFileInfoList list = dir.entryInfoList();
    if(list.empty())
        return;

    int i = 0;
    do {
        QFileInfo info = list.at(i);
        versions.push_back(info.fileName().toStdString());
    } while(++i < list.size());
}

void AsyncUpdater::CheckFinish()
{
    emit signal_check_finish(m_has_new_version);
}

bool AsyncUpdater::IsUpdatePackage(const std::string &file_name,
                                   const std::string &/*pattern*/)
{
    return file_name.find(this->m_tool_name) != std::string::npos
            && file_name.find(".zip") != std::string::npos;
}

void AsyncUpdater::processError(QProcess::ProcessError err)
{
    switch(err)
    {
    case QProcess::FailedToStart:
        Utils::flashtool_message_box(nullptr, nullptr, INFORMATION_MSGBOX, tr("Smart Phone Flash Tool"), tr("Failed to Start Updater.exe!"), tr("OK"));
        break;

    case QProcess::Crashed:
        Utils::flashtool_message_box(nullptr, nullptr, INFORMATION_MSGBOX, tr("Smart Phone Flash Tool"), tr("Crashed!"), tr("OK"));
        break;

    case QProcess::Timedout:
        Utils::flashtool_message_box(nullptr, nullptr, INFORMATION_MSGBOX, tr("Smart Phone Flash Tool"), tr("Time out!"), tr("OK"));
        break;

    default:
        Utils::flashtool_message_box(nullptr, nullptr, INFORMATION_MSGBOX, tr("Smart Phone Flash Tool"), tr("Unknow Error!"), tr("OK"));
        break;
    }
}
