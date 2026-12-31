#ifndef SOCIDCERTBUILDER_H
#define SOCIDCERTBUILDER_H

#include <QByteArray>
#include <QString>
#include <QtGlobal>

class SocIdCertBuilder
{
public:
    static QByteArray parseSocIdHex(const QString &text, QString *error = nullptr);
    static QByteArray readSocIdFile(const QString &path, QString *error = nullptr);
    static QByteArray patchCertPackage(const QString &package_path,
                                       const QByteArray &soc_id,
                                       QString *error = nullptr);
    static QString findDefaultTemplate(bool use_ver2, QString *error = nullptr);
    static bool validateTemplateProfile(const QByteArray &blob, bool use_ver2,
                                        QString *error = nullptr);

    static QString sha256Hex(const QByteArray &data);
    static quint16 xor16Le(const QByteArray &data);

    static bool extractE0RejectionCode(const QString &error_msg, quint32 *raw_code);
    static QString describeE0Rejection(quint32 raw_code);

private:
    static void setError(QString *error, const QString &message);
};

#endif // SOCIDCERTBUILDER_H
