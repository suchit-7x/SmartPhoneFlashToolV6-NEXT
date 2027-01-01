#include "GitHubRelease.h"

#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QStringList>

#include "../Logger/Log.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <vector>
#endif

namespace {

const QString kDefaultRepo = QStringLiteral("Mndvv/SmartPhoneFlashToolV6-NEXT");
QString g_repo = kDefaultRepo;

const wchar_t kUserAgent[] = L"SPFlashToolV6-NEXT-Updater/1.0";

#ifdef _WIN32

std::wstring toWide(const QString &s)
{
    return s.toStdWString();
}

// Crack `https://host[:port]/path` into WinHTTP components.
struct UrlParts
{
    bool secure;
    std::wstring host;
    INTERNET_PORT port;
    std::wstring path;
};

bool parseUrl(const QString &url, UrlParts *parts, QString *error_out)
{
    if (!url.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive)
        && !url.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)) {
        if (error_out) *error_out = QStringLiteral("unsupported URL scheme: %1").arg(url);
        return false;
    }

    parts->secure = url.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive);
    const int scheme_len = parts->secure ? 8 : 7;

    const QString rest = url.mid(scheme_len);
    const int slash = rest.indexOf(QLatin1Char('/'));

    QString host_port = (slash < 0) ? rest : rest.left(slash);
    parts->path = toWide(slash < 0 ? QStringLiteral("/") : rest.mid(slash));

    QString host = host_port;
    parts->port = parts->secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;

    const int colon = host_port.lastIndexOf(QLatin1Char(':'));
    if (colon >= 0) {
        bool ok = false;
        const int parsed = host_port.mid(colon + 1).toInt(&ok);
        if (!ok || parsed <= 0 || parsed > 65535) {
            if (error_out) *error_out = QStringLiteral("bad port in URL: %1").arg(url);
            return false;
        }
        parts->port = static_cast<INTERNET_PORT>(parsed);
        host = host_port.left(colon);
    }

    if (host.isEmpty()) {
        if (error_out) *error_out = QStringLiteral("missing host in URL: %1").arg(url);
        return false;
    }

    parts->host = toWide(host);
    return true;
}

class WinHttpHandle
{
public:
    explicit WinHttpHandle(HINTERNET h = nullptr) : m_h(h) {}
    ~WinHttpHandle() { if (m_h) WinHttpCloseHandle(m_h); }
    HINTERNET get() const { return m_h; }
    HINTERNET *addr() { return &m_h; }
    void reset(HINTERNET h) { if (m_h) WinHttpCloseHandle(m_h); m_h = h; }
private:
    HINTERNET m_h;
    WinHttpHandle(const WinHttpHandle &);
    WinHttpHandle &operator=(const WinHttpHandle &);
};

QString lastErrorText(const char *where)
{
    return QStringLiteral("%1 failed, Win32 error %2").arg(QLatin1String(where)).arg(GetLastError());
}

#endif // _WIN32

} // namespace

GitHubRelease::GitHubRelease()
{
}

GitHubRelease::~GitHubRelease()
{
}

QString GitHubRelease::defaultRepo()
{
    return kDefaultRepo;
}

void GitHubRelease::setRepo(const QString &owner_repo)
{
    if (!owner_repo.trimmed().isEmpty()) {
        g_repo = owner_repo.trimmed();
    }
}

#ifdef _WIN32

bool GitHubRelease::winHttpGet(const QString &url,
                               QByteArray *body_out,
                               QString *error_out,
                               int timeout_ms)
{
    if (!body_out) {
        if (error_out) *error_out = QStringLiteral("no output buffer");
        return false;
    }
    body_out->clear();

    UrlParts parts;
    if (!parseUrl(url, &parts, error_out)) {
        return false;
    }

    WinHttpHandle session(WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpOpen");
        return false;
    }

    const int t = (timeout_ms > 0) ? timeout_ms : 15000;
    WinHttpSetTimeouts(session.get(), t, t, t, t);

    WinHttpHandle connection(WinHttpConnect(session.get(), parts.host.c_str(), parts.port, 0));
    if (!connection.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpConnect");
        return false;
    }

    const DWORD flags = parts.secure ? WINHTTP_FLAG_SECURE : 0;
    WinHttpHandle request(WinHttpOpenRequest(connection.get(), L"GET", parts.path.c_str(),
                                             nullptr, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!request.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpOpenRequest");
        return false;
    }

    const wchar_t headers[] = L"Accept: application/vnd.github+json\r\n"
                              L"X-GitHub-Api-Version: 2022-11-28\r\n"
                              L"User-Agent: SPFlashToolV6-NEXT-Updater\r\n";

    if (!WinHttpSendRequest(request.get(), headers, static_cast<DWORD>(-1L),
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        if (error_out) *error_out = lastErrorText("WinHttpSendRequest");
        return false;
    }

    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
        if (error_out) *error_out = lastErrorText("WinHttpReceiveResponse");
        return false;
    }

    DWORD status = 0;
    DWORD status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(),
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                             WINHTTP_NO_HEADER_INDEX)) {
        if (error_out) *error_out = lastErrorText("WinHttpQueryHeaders(status)");
        return false;
    }

    if (status != 200) {
        if (error_out) *error_out = QStringLiteral("HTTP %1 from %2").arg(status).arg(url);
        return false;
    }

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &avail)) {
            if (error_out) *error_out = lastErrorText("WinHttpQueryDataAvailable");
            return false;
        }
        if (avail == 0) {
            break;
        }

        std::vector<char> chunk(avail);
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk.data(), avail, &read)) {
            if (error_out) *error_out = lastErrorText("WinHttpReadData");
            return false;
        }
        if (read == 0) {
            break;
        }
        body_out->append(chunk.data(), static_cast<int>(read));

        if (body_out->size() > 32 * 1024 * 1024) {
            if (error_out) *error_out = QStringLiteral("response too large");
            return false;
        }
    }

    return true;
}

bool GitHubRelease::winHttpDownload(const QString &url,
                                    const QString &local_path,
                                    QString *error_out,
                                    int timeout_ms)
{
    UrlParts parts;
    if (!parseUrl(url, &parts, error_out)) {
        return false;
    }

    WinHttpHandle session(WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpOpen");
        return false;
    }

    const int t = (timeout_ms > 0) ? timeout_ms : 120000;
    WinHttpSetTimeouts(session.get(), t, t, t, t);

    WinHttpHandle connection(WinHttpConnect(session.get(), parts.host.c_str(), parts.port, 0));
    if (!connection.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpConnect");
        return false;
    }

    const DWORD flags = parts.secure ? WINHTTP_FLAG_SECURE : 0;
    WinHttpHandle request(WinHttpOpenRequest(connection.get(), L"GET", parts.path.c_str(),
                                             nullptr, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!request.get()) {
        if (error_out) *error_out = lastErrorText("WinHttpOpenRequest");
        return false;
    }

    // Redirects must stay enabled for GitHub release download URLs.
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY,
                     &redirect_policy, sizeof(redirect_policy));

    const wchar_t headers[] = L"User-Agent: SPFlashToolV6-NEXT-Updater\r\n";

    if (!WinHttpSendRequest(request.get(), headers, static_cast<DWORD>(-1L),
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        if (error_out) *error_out = lastErrorText("WinHttpSendRequest");
        return false;
    }

    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
        if (error_out) *error_out = lastErrorText("WinHttpReceiveResponse");
        return false;
    }

    DWORD status = 0;
    DWORD status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(),
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                             WINHTTP_NO_HEADER_INDEX)) {
        if (error_out) *error_out = lastErrorText("WinHttpQueryHeaders(status)");
        return false;
    }

    if (status != 200) {
        if (error_out) *error_out = QStringLiteral("HTTP %1 from %2").arg(status).arg(url);
        return false;
    }

    const QFileInfo info(local_path);
    if (!info.absoluteDir().exists() && !QDir().mkpath(info.absolutePath())) {
        if (error_out) *error_out = QStringLiteral("cannot create %1").arg(info.absolutePath());
        return false;
    }

    QFile file(local_path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error_out) *error_out = QStringLiteral("cannot open %1 for writing").arg(local_path);
        return false;
    }

    qint64 written = 0;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &avail)) {
            if (error_out) *error_out = lastErrorText("WinHttpQueryDataAvailable");
            file.close();
            file.remove();
            return false;
        }
        if (avail == 0) {
            break;
        }

        std::vector<char> chunk(avail);
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk.data(), avail, &read)) {
            if (error_out) *error_out = lastErrorText("WinHttpReadData");
            file.close();
            file.remove();
            return false;
        }
        if (read == 0) {
            break;
        }

        if (file.write(chunk.data(), static_cast<qint64>(read)) != static_cast<qint64>(read)) {
            if (error_out) *error_out = QStringLiteral("short write to %1").arg(local_path);
            file.close();
            file.remove();
            return false;
        }
        written += read;
    }

    file.close();

    if (written == 0) {
        if (error_out) *error_out = QStringLiteral("empty download from %1").arg(url);
        file.remove();
        return false;
    }

    return true;
}

#else // !_WIN32

bool GitHubRelease::winHttpGet(const QString &, QByteArray *, QString *error_out, int)
{
    if (error_out) *error_out = QStringLiteral("update checks are Windows-only");
    return false;
}

bool GitHubRelease::winHttpDownload(const QString &, const QString &, QString *error_out, int)
{
    if (error_out) *error_out = QStringLiteral("update download is Windows-only");
    return false;
}

#endif // _WIN32

QList<GitHubRelease::Release> GitHubRelease::fetchReleases(const QString &owner_repo,
                                                          QString *error_out,
                                                          int timeout_ms)
{
    QList<Release> releases;

    if (error_out) error_out->clear();

    const QString repo = owner_repo.trimmed().isEmpty() ? g_repo : owner_repo.trimmed();
    const QString url = QStringLiteral("https://api.github.com/repos/%1/releases?per_page=30").arg(repo);

    QByteArray body;
    if (!winHttpGet(url, &body, error_out, timeout_ms)) {
        LOGE("GitHub release query failed: %s", error_out ? error_out->toStdString().c_str() : "");
        return releases;
    }

    QJsonParseError parse_error;
    const QJsonDocument doc = QJsonDocument::fromJson(body, &parse_error);
    if (parse_error.error != QJsonParseError::NoError) {
        if (error_out) *error_out = QStringLiteral("JSON: %1").arg(parse_error.errorString());
        LOGE("GitHub release JSON error: %s", qPrintable(parse_error.errorString()));
        return releases;
    }

    if (!doc.isArray()) {
        if (error_out) *error_out = QStringLiteral("unexpected response from %1 (not a JSON array)").arg(url);
        return releases;
    }

    const QJsonArray array = doc.array();
    for (int i = 0; i < array.size(); ++i) {
        const QJsonObject obj = array.at(i).toObject();

        Release rel;
        rel.tag_name   = obj.value(QStringLiteral("tag_name")).toString();
        rel.name       = obj.value(QStringLiteral("name")).toString();
        rel.html_url   = obj.value(QStringLiteral("html_url")).toString();
        rel.body       = obj.value(QStringLiteral("body")).toString();
        rel.prerelease = obj.value(QStringLiteral("prerelease")).toBool();
        rel.draft      = obj.value(QStringLiteral("draft")).toBool();

        if (rel.tag_name.isEmpty()) {
            continue;
        }

        const QJsonArray assets = obj.value(QStringLiteral("assets")).toArray();
        for (int j = 0; j < assets.size(); ++j) {
            const QJsonObject a = assets.at(j).toObject();
            Asset asset;
            asset.name         = a.value(QStringLiteral("name")).toString();
            asset.download_url = a.value(QStringLiteral("browser_download_url")).toString();
            asset.size         = static_cast<qint64>(a.value(QStringLiteral("size")).toDouble());

            // GitHub reports "sha256:<hex>". Older releases have no digest.
            QString digest = a.value(QStringLiteral("digest")).toString();
            if (digest.startsWith(QStringLiteral("sha256:"), Qt::CaseInsensitive)) {
                asset.sha256 = digest.mid(7).toLower();
            }

            if (!asset.name.isEmpty() && !asset.download_url.isEmpty()) {
                rel.assets.append(asset);
            }
        }

        releases.append(rel);
    }

    return releases;
}

bool GitHubRelease::fetchLatest(const QString &owner_repo,
                               Release *release_out,
                               QString *error_out,
                               int timeout_ms)
{
    if (!release_out) {
        if (error_out) *error_out = QStringLiteral("no output release");
        return false;
    }

    if (error_out) error_out->clear();

    const QList<Release> releases = fetchReleases(owner_repo, error_out, timeout_ms);

    Release best;
    QString best_version;
    bool have_best = false;

    for (int i = 0; i < releases.size(); ++i) {
        const Release &rel = releases.at(i);
        if (!rel.isUsable()) {
            // Draft and pre-release entries are never offered as updates.
            continue;
        }

        const QString version = normalizeVersion(rel.tag_name);
        if (version.isEmpty()) {
            continue;
        }

        if (!have_best || compareVersions(version, best_version) > 0) {
            best = rel;
            best_version = version;
            have_best = true;
        }
    }

    if (!have_best) {
        if (error_out && error_out->isEmpty()) {
            error_out->clear();  // fetch worked, simply nothing to offer
        }
        return false;
    }

    *release_out = best;
    return true;
}

QString GitHubRelease::normalizeVersion(const QString &raw)
{
    QString text = raw.trimmed();

    if (text.startsWith(QLatin1Char('v')) || text.startsWith(QLatin1Char('V'))) {
        text = text.mid(1);
    }

    static const QRegularExpression numeric_run(
                QStringLiteral("^([0-9]+(?:\\.[0-9]+)*)"));

    const QRegularExpressionMatch match = numeric_run.match(text);
    if (!match.hasMatch()) {
        return QString();
    }

    return match.captured(1);
}

int GitHubRelease::compareVersions(const QString &lhs, const QString &rhs)
{
    const QString left  = normalizeVersion(lhs);
    const QString right = normalizeVersion(rhs);

    if (left.isEmpty() && right.isEmpty()) return 0;
    if (left.isEmpty()) return -1;
    if (right.isEmpty()) return 1;

    const QStringList a = left.split(QLatin1Char('.'));
    const QStringList b = right.split(QLatin1Char('.'));

    const int count = qMax(a.size(), b.size());
    for (int i = 0; i < count; ++i) {
        const QString as = (i < a.size()) ? a.at(i) : QStringLiteral("0");
        const QString bs = (i < b.size()) ? b.at(i) : QStringLiteral("0");

        bool ok_a = false;
        bool ok_b = false;
        const qulonglong an = as.toULongLong(&ok_a);
        const qulonglong bn = bs.toULongLong(&ok_b);

        if (ok_a && ok_b) {
            if (an < bn) return -1;
            if (an > bn) return 1;
            continue;
        }

        const int cmp = as.compare(bs, Qt::CaseInsensitive);
        if (cmp != 0) return cmp;
    }

    return 0;
}

GitHubRelease::Asset GitHubRelease::Release::assetBySuffix(const QString &suffix) const
{
    for (int i = 0; i < assets.size(); ++i) {
        if (assets.at(i).name.endsWith(suffix, Qt::CaseInsensitive)) {
            return assets.at(i);
        }
    }
    return Asset();
}

bool GitHubRelease::downloadToFile(const QString &url,
                                   const QString &local_path,
                                   QString *error_out,
                                   int timeout_ms)
{
    if (error_out) error_out->clear();
    return winHttpDownload(url, local_path, error_out, timeout_ms);
}

QString GitHubRelease::fileSha256(const QString &local_path)
{
    QFile file(local_path);
    if (!file.open(QIODevice::ReadOnly)) {
        return QString();
    }

    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&file)) {
        return QString();
    }

    return QString::fromLatin1(hash.result().toHex());
}
