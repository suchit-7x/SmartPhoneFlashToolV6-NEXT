#ifndef ASYNCUPDATER_H
#define ASYNCUPDATER_H

#include <QObject>
#include <QString>
#include <QtCore/QThread>
#include <vector>
#include <QProcess>
#include <QFuture>
#include <QJsonObject>

#include "../../Utility/GitHubRelease.h"

class AsyncUpdater : public QObject
{
    Q_OBJECT

public:
    typedef enum _UpdateFailReason
    {
        unknown_reason = 0,
        lack_of_update_files,
        start_update_exe_fail,
        download_failed,
        checksum_mismatch,
        extract_failed
    } UpdateFailReason;

public:
    explicit AsyncUpdater(QObject *parent);
    ~AsyncUpdater();

    bool IsUpdatePackage(const std::string &file_name, const std::string &pattern);
    bool hasNewVersion() {return m_has_new_version;}

    void CheckAsyncNewVersion();
    void CheckUpdate();
    void CheckFinish();

    void AsyncUpdateTool();
    void UpdateTool();

    const QString &GetReleaseNotes() const { return m_release_notes;}
    const QString &GetVersionInfo() const { return m_new_version;}

    // Persisted "Remind me later" marker.
    static QString skippedVersion();
    static void setSkippedVersion(const QString &version);
    static void clearSkippedVersion();

    // Release tag of the currently installed files ("V1.0" when unset).
    static QString installedTag();
    static void setInstalledTag(const QString &tag);

    void waitForFinished();

private:
    void GetAllVersions(std::vector<std::string> &versions);
    void processError(QProcess::ProcessError err);
    void ReadReleaseNotes(const std::string &path);
    bool parseJsonFile(const std::string &json_file, QJsonObject &jsonObject) const;
    void ConstructReleaseNotes(const QJsonObject &jsonObject);
    bool UpdateToolsPreCheck() const;
    void DoUpdateTool();
    bool RunAsAdmin(const QString &appName, const QStringList &paramterList) const;
    void parserUpdateInfo();

    void ConstructReleaseNotesFromBody(const QString &body);
    bool SelectAsset();
    bool EnsurePackageDownloaded(QString *error_out);
    bool ExtractPackage(QString *staging_dir_out, QString *error_out);
    bool LaunchApplier(const QString &staging_dir, QString *error_out);
    static bool IsDirectoryWritable(const QString &dir);

private:
    // variables from update.ini file
    std::string m_release_folder;
    std::string m_updater_exe;
    std::string m_release_note_file;
    std::string m_current_version;
    std::string m_tool_name;

    bool m_has_new_version;
    QString m_new_version;
    QString m_release_notes;

    // GitHub release state
    GitHubRelease::Release m_release;
    QString m_asset_name;
    QString m_asset_url;
    QString m_asset_sha256;
    qint64  m_asset_size;
    QString m_local_zip;
    QString m_staging_dir;

    QFuture<void> future;
    QThread *m_worker_thread;

signals:
    void signal_check_finish(bool bUpdate);
    void signal_update_finish();
    void signal_update_failed(AsyncUpdater::UpdateFailReason);

public slots:
};

#endif // ASYNCUPDATER_H
