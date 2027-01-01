#ifndef GITHUBRELEASE_H
#define GITHUBRELEASE_H

#include <QString>
#include <QByteArray>
#include <QList>
#include <QSharedPointer>
#include <QtGlobal>

// Minimal GitHub Releases client.
//
// Transport is WinHTTP so the tool does not depend on a Qt TLS backend. The
// stock SP Flash Tool V6 runtime ships OpenSSL 1.0.2d (libeay32/ssleay32) while
// Qt5Network 5.14.2 was built against OpenSSL 1.1.1 (libssl-1_1/libcrypto-1_1),
// so QNetworkAccessManager cannot negotiate HTTPS in that deployment.
class GitHubRelease
{
public:
    struct Asset
    {
        QString name;
        QString download_url;
        qint64 size;
        QString sha256;      // lowercase hex, empty when the API omits it
    };

    struct Release
    {
        QString tag_name;
        QString name;
        QString html_url;
        QString body;
        bool prerelease;
        bool draft;
        QList<Asset> assets;

        bool isUsable() const { return !draft && !prerelease; }
        Asset assetBySuffix(const QString &suffix) const;
    };

    GitHubRelease();
    ~GitHubRelease();

    // "owner/repo"
    static QString defaultRepo();
    static void setRepo(const QString &owner_repo);

    // Newest non-draft, non-prerelease release. Empty list on any failure.
    static QList<Release> fetchReleases(const QString &owner_repo,
                                        QString *error_out = nullptr,
                                        int timeout_ms = 15000);

    // Highest usable release. `error_out` stays empty when the fetch worked but
    // no usable release exists.
    static bool fetchLatest(const QString &owner_repo,
                            Release *release_out,
                            QString *error_out = nullptr,
                            int timeout_ms = 15000);

    // Dotted-numeric comparison, tolerant of a leading 'v'/'V'. Non-numeric
    // trailing components are ignored. Returns <0, 0 or >0.
    static int compareVersions(const QString &lhs, const QString &rhs);

    // Extract leading dotted numeric run, e.g. "V1.0" -> "1.0", "v2.3.4-beta"
    // -> "2.3.4". Returns an empty string when no numeric component exists.
    static QString normalizeVersion(const QString &raw);

    // Download a URL to a local file. Returns false and fills `error_out` on
    // failure. Partial files are removed.
    static bool downloadToFile(const QString &url,
                               const QString &local_path,
                               QString *error_out = nullptr,
                               int timeout_ms = 120000);

    // SHA-256 of a local file, lowercase hex. Empty string on failure.
    static QString fileSha256(const QString &local_path);

private:
    static bool winHttpGet(const QString &url,
                           QByteArray *body_out,
                           QString *error_out,
                           int timeout_ms);
    static bool winHttpDownload(const QString &url,
                                const QString &local_path,
                                QString *error_out,
                                int timeout_ms);
};

#endif // GITHUBRELEASE_H
