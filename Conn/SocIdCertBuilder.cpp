#include "SocIdCertBuilder.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>

namespace {

const int kPackageSize = 0xB00;
const int kTokenOffset = 0xA40;
const int kTokenLength = 0x20;
const int kHeaderSize = 0x6C;

quint16 readLe16(const QByteArray &data, int offset)
{
    return static_cast<quint16>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint16>(static_cast<quint8>(data.at(offset + 1))) << 8);
}

quint32 readLe32(const QByteArray &data, int offset)
{
    return static_cast<quint32>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 1))) << 8) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 2))) << 16) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 3))) << 24);
}

bool isHexDigit(QChar ch)
{
    const ushort c = ch.unicode();
    return (c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F');
}

} // namespace

void SocIdCertBuilder::setError(QString *error, const QString &message)
{
    if (error) {
        *error = message;
    }
}

QByteArray SocIdCertBuilder::parseSocIdHex(const QString &text, QString *error)
{
    QString input = text.trimmed();
    if (input.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
        input.remove(0, 2);
    }

    QString compact;
    compact.reserve(input.size());
    for (int i = 0; i < input.size(); ++i) {
        const QChar ch = input.at(i);
        if (ch.isSpace() || ch.unicode() == ':' || ch.unicode() == '-') {
            continue;
        }
        if (!isHexDigit(ch)) {
            setError(error, QStringLiteral("SoC ID contains non-hex character '%1'").arg(ch));
            return QByteArray();
        }
        compact.append(ch);
    }

    if (compact.size() != 64) {
        setError(error, QStringLiteral("SoC ID must contain exactly 64 hex characters (32 bytes), got %1")
                 .arg(compact.size()));
        return QByteArray();
    }
    return QByteArray::fromHex(compact.toLatin1());
}

QByteArray SocIdCertBuilder::readSocIdFile(const QString &path, QString *error)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("cannot open SoC ID file '%1': %2")
                 .arg(path, file.errorString()));
        return QByteArray();
    }
    const QByteArray raw = file.readAll();
    if (raw.size() == 32) {
        return raw;
    }
    return parseSocIdHex(QString::fromLatin1(raw), error);
}

QByteArray SocIdCertBuilder::patchCertPackage(const QString &package_path,
                                              const QByteArray &soc_id,
                                              QString *error)
{
    if (soc_id.size() != kTokenLength) {
        setError(error, QStringLiteral("SoC ID is %1 bytes, expected 32").arg(soc_id.size()));
        return QByteArray();
    }

    QFile file(package_path);
    if (!file.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("cannot open cert package '%1': %2")
                 .arg(package_path, file.errorString()));
        return QByteArray();
    }
    QByteArray blob = file.readAll();
    file.close();

    if (blob.size() != kPackageSize) {
        setError(error, QStringLiteral("cert package size is %1, expected 0xB00 (%2)")
                 .arg(blob.size()).arg(kPackageSize));
        return QByteArray();
    }
    if (readLe16(blob, 0x18) != 5 ||
            static_cast<quint8>(blob.at(0x1B)) != 5 ||
            readLe32(blob, 0x20) != static_cast<quint32>(kPackageSize) ||
            readLe32(blob, 0x2C) != static_cast<quint32>(kPackageSize - kHeaderSize) ||
            static_cast<quint8>(blob.at(kHeaderSize)) != 7 ||
            readLe32(blob, 0x34) != 0xC2610000u ||
            readLe32(blob, 0x68) != 0x81u) {
        setError(error, QStringLiteral("cert package layout is not yunluo 0xB00 selector-5 subtype-7"));
        return QByteArray();
    }

    const QByteArray expectedPin = QCryptographicHash::hash(blob.left(kHeaderSize),
                                                            QCryptographicHash::Sha256);
    if (blob.mid(0x7CC, 0x20) != expectedPin) {
        setError(error, QStringLiteral("cert package main hash pin mismatch at 0x7cc"));
        return QByteArray();
    }

    const int expected_types[4] = {1, 1, 3, 4};
    int offset = kHeaderSize + 4;
    int last_offset = 0;
    for (int i = 0; i < 4; ++i) {
        if (offset + 0x10 > blob.size() || readLe32(blob, offset) != 0xE291F358u) {
            setError(error, QStringLiteral("cert package bad TLV magic at 0x%1")
                     .arg(offset, 0, 16));
            return QByteArray();
        }
        const int entry_size = readLe16(blob, offset + 8);
        const int entry_type = static_cast<int>((readLe32(blob, offset + 0xC) >> 16) & 0xF);
        // The genuine 0xB00 package ends with a type-4 node whose declared
        // 0x144 size extends past EOF (0xa30 + 0x144 = 0xb74); the BootROM
        // scanner only needs its 0x10-byte header and reads the token at
        // 0xa40. Bound checks apply to the first three entries only, matching
        // the vetted layout in yunluo_tokenpkg_audit.py parse_pkg().
        if (entry_size <= 0 || entry_type != expected_types[i] ||
                (i < 3 && offset + entry_size > blob.size())) {
            setError(error, QStringLiteral("cert package bad TLV at 0x%1: type=%2 size=0x%3")
                     .arg(offset, 0, 16).arg(entry_type).arg(entry_size, 0, 16));
            return QByteArray();
        }
        last_offset = offset;
        offset += entry_size;
    }
    if (last_offset + 0x10 != kTokenOffset) {
        setError(error, QStringLiteral("cert package token offset is 0x%1, expected 0xa40")
                 .arg(last_offset + 0x10, 0, 16));
        return QByteArray();
    }
    for (int i = 0x8FC; i < 0x91C; ++i) {
        if (blob.at(i) != '\0') {
            setError(error, QStringLiteral("cert package fixed nodeC token at 0x8fc is not zero"));
            return QByteArray();
        }
    }

    blob.replace(kTokenOffset, kTokenLength, soc_id);
    return blob;
}

QString SocIdCertBuilder::findDefaultTemplate(bool use_ver2, QString *error)
{
    const QString file_name = use_ver2
            ? QStringLiteral("tokpkg_sub7_ver2.bin")
            : QStringLiteral("tokpkg_sub7_final.bin");
    const QString app_dir = QCoreApplication::applicationDirPath();
    const QStringList candidates {
        QDir(app_dir).filePath(file_name),
        QDir(app_dir + QStringLiteral("/Libs")).filePath(file_name),
        QDir::cleanPath(app_dir + QStringLiteral("/../../Libs/") + file_name),
        QDir::cleanPath(app_dir + QStringLiteral("/../../../Libs/") + file_name),
    };
    for (const QString &path : candidates) {
        if (QFileInfo::exists(path)) {
            return QDir::cleanPath(path);
        }
    }
    setError(error, QStringLiteral(
            "automatic SoC-ID cert requires %1 beside SPFlashToolV6.exe or in Libs")
             .arg(file_name));
    return QString();
}

bool SocIdCertBuilder::validateTemplateProfile(const QByteArray &blob, bool use_ver2,
                                                QString *error)
{
    if (blob.size() != kPackageSize) {
        setError(error, QStringLiteral("cert template size is %1, expected 0xB00")
                 .arg(blob.size()));
        return false;
    }
    const char *expected_sha = use_ver2
            ? "a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b"
            : "37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec";
    const QString actual_sha = sha256Hex(blob);
    if (actual_sha != QLatin1String(expected_sha)) {
        setError(error, QStringLiteral("cert template sha256 %1 does not match expected %2 profile %3")
                 .arg(actual_sha, QLatin1String(expected_sha),
                      use_ver2 ? QStringLiteral("ver2") : QStringLiteral("final")));
        return false;
    }
    const quint16 expected_version = use_ver2 ? 0xDF : 0x1F;
    const quint16 expected_major = use_ver2 ? 2 : 1;
    if (readLe16(blob, 0x5DC) != expected_major ||
            readLe16(blob, 0x5DE) != expected_version) {
        setError(error, QStringLiteral("cert template version pair (%1,%2) does not match %3 profile")
                 .arg(readLe16(blob, 0x5DC)).arg(readLe16(blob, 0x5DE))
                 .arg(use_ver2 ? QStringLiteral("ver2") : QStringLiteral("final")));
        return false;
    }
    return true;
}

QString SocIdCertBuilder::sha256Hex(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
}

quint16 SocIdCertBuilder::xor16Le(const QByteArray &data)
{
    quint16 value = 0;
    const int even = data.size() & ~1;
    for (int i = 0; i < even; i += 2) {
        value ^= readLe16(data, i);
    }
    if (data.size() & 1) {
        value ^= static_cast<quint8>(data.at(data.size() - 1));
    }
    return value;
}

bool SocIdCertBuilder::extractE0RejectionCode(const QString &error_msg, quint32 *raw_code)
{
    if (!raw_code) {
        return false;
    }
    QRegularExpression re(QStringLiteral(
            "BROM_SCMD_SEND_CERT\\s+error\\.\\s*code\\s+0x([0-9A-Fa-f]+)"),
            QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch match = re.match(error_msg);
    if (!match.hasMatch()) {
        return false;
    }
    bool ok = false;
    const uint value = match.captured(1).toUInt(&ok, 16);
    if (!ok) {
        return false;
    }
    *raw_code = static_cast<quint32>(value);
    return true;
}

QString SocIdCertBuilder::describeE0Rejection(quint32 raw_code)
{
    switch (raw_code) {
    case 0x7011:
        return QStringLiteral(
                "E0 rejection 0x7011: trailing SoC_ID token mismatch; the package key/signature "
                "path passed up to the token compare, so only the 32-byte token is wrong for this "
                "cert package. Regenerate it from this exact device's raw 0xE7 SoC_ID and retry in "
                "a fresh BROM session.");
    case 0x700e:
        return QStringLiteral(
                "E0 rejection 0x700e: package verifier/PSS policy rejected this cert chain on this "
                "BootROM. A SoC_ID-only token patch is not enough; mint a target-specific package "
                "from this target's BootROM (ROM slot A0 + fresh constrained K1/K2/K3 + PSS), then "
                "set the token.");
    case 0x700f:
        return QStringLiteral(
                "E0 rejection 0x700f: upload size rejected (expected exactly 0xB00 bytes). This is "
                "a malformed or wrong cert package, not a token mismatch.");
    case 0x7014:
        return QStringLiteral(
                "E0 rejection 0x7014: selector rejected by this BootROM. A token-only retry cannot "
                "fix this; use a target-specific minted package/selector accepted by this BootROM.");
    default:
        return QStringLiteral(
                "E0 rejection 0x%1: unmapped raw device code; surfaced unchanged. Do not assume "
                "token-only vs target-mint without further evidence.")
                .arg(raw_code, 0, 16);
    }
}
