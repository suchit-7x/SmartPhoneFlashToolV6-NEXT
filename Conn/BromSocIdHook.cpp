#include "BromSocIdHook.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#else
#include <dlfcn.h>
#include <link.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cerrno>
#include <cstdarg>
#include "../Inc/Flash.Mode.API.h"
#endif

#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStringList>
#include <QStringLiteral>

#include "SocIdCertBuilder.h"
#include "SocIdTargetMinter.h"
#include "../Logger/Log.h"

namespace {

#ifdef _WIN32
// flash.dll transport wrappers (sha256 e9dd9e...):
//   0x1004b870  int __thiscall read (this, void *buf, int len, int timeout)
//   0x1004ba70  int __thiscall write(this, const void *buf, int len, int timeout)
// Each starts with 55 8B EC 6A FF (push ebp; mov ebp,esp; push -1), exactly
// five bytes with no relative instructions, so a 5-byte JMP detour is safe.
const DWORD kFlashReadWrapperRva = 0x0004b870;
const DWORD kFlashWriteWrapperRva = 0x0004ba70;
#endif

const quint32 kEfuse60Addr = 0x11C10060u;
const quint32 kEfuse120Addr = 0x11C10120u;
const quint32 kEfuse130Addr = 0x11C10130u;
const quint32 kEfuse10810Addr = 0x11C10810u;

#ifdef _WIN32
using ReadWrapperFn = int (__fastcall *)(void *self, void *dummy,
                                         unsigned char *buf, int len, int timeout);
using WriteWrapperFn = int (__fastcall *)(void *self, void *dummy,
                                          const unsigned char *buf, int len, int timeout);
#else
using ReadWrapperFn = int (*)(void *self, unsigned char *buf, int len, int timeout);
using WriteWrapperFn = int (*)(void *self, const unsigned char *buf, int len, int timeout);
#endif

struct ModulePatch {
#ifdef _WIN32
    HMODULE module;
#else
    void *module;
#endif
    quintptr base;
    quintptr end;
    ReadWrapperFn original_read;
    WriteWrapperFn original_write;
};

int callOriginalRead(const ModulePatch *patch, void *self,
                     unsigned char *buf, int len, int timeout)
{
#ifdef _WIN32
    return patch->original_read(self, nullptr, buf, len, timeout);
#else
    return patch->original_read(self, buf, len, timeout);
#endif
}

int callOriginalWrite(const ModulePatch *patch, void *self,
                      const unsigned char *buf, int len, int timeout)
{
#ifdef _WIN32
    return patch->original_write(self, nullptr, buf, len, timeout);
#else
    return patch->original_write(self, buf, len, timeout);
#endif
}

enum class CaptureState {
    Idle,
    WaitHwEcho,
    WaitHwCode,
    WaitHwStatus,
    WaitEcho,
    WaitLength,
    WaitSocId,
    WaitE7Status,
    FollowupPending,
    Processing,
    Done,
    Failed,
    Blocked
};

bool g_hooksInstalled = false;
std::vector<ModulePatch> g_patches;

std::mutex g_mutex;
CaptureState g_state = CaptureState::Idle;
void *g_deviceContext = nullptr;
QByteArray g_accum;
QString g_outCertPath;
bool g_captured = false;
QByteArray g_capturedSocId;
bool g_patchFailed = false;
bool g_blockE0 = false;
bool g_e0Intercepted = false;
bool g_preloader = false;
bool g_autoArmed = false;
bool g_protocolResolved = false;
bool g_expectA0Reply = false;
bool g_expectFeReply = false;
void *g_handshakeContext = nullptr;
QString g_lastError;
int g_debugWrites = 0;
int g_debugReads = 0;
int g_hwcode = -1;
bool g_hwcodeValid = false;
QByteArray g_pendingSocId;
int g_lastTimeout = 2000;

QByteArray be32Bytes(quint32 value)
{
    QByteArray out(4, '\0');
    out[0] = static_cast<char>((value >> 24) & 0xFF);
    out[1] = static_cast<char>((value >> 16) & 0xFF);
    out[2] = static_cast<char>((value >> 8) & 0xFF);
    out[3] = static_cast<char>(value & 0xFF);
    return out;
}

quint32 readBe32(const QByteArray &data, int offset = 0)
{
    return (static_cast<quint32>(static_cast<quint8>(data.at(offset))) << 24) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 1))) << 16) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 2))) << 8) |
            static_cast<quint32>(static_cast<quint8>(data.at(offset + 3)));
}

quint16 readBe16(const QByteArray &data, int offset = 0)
{
    return static_cast<quint16>(
            (static_cast<quint16>(static_cast<quint8>(data.at(offset))) << 8) |
            static_cast<quint16>(static_cast<quint8>(data.at(offset + 1))));
}

QByteArray hexPreview(const QByteArray &data, int max_bytes = 8)
{
    return data.left(max_bytes).toHex();
}

void resetCaptureLocked()
{
    g_state = CaptureState::Idle;
    g_deviceContext = nullptr;
    g_accum.clear();
    g_pendingSocId.clear();
}

void failCaptureLocked(const QString &reason)
{
    g_state = CaptureState::Failed;
    g_patchFailed = true;
    g_blockE0 = true;
    g_captured = false;
    g_capturedSocId.clear();
    g_lastError = QStringLiteral(
            "SPFlash cannot mint a target-specific cert package for this device: %1. "
            "No 0xE0 was sent. Supply a cert manually in Security Mode > "
            "Certification File.").arg(reason);
    LOGE("automatic SoC-ID capture failed: %s", qPrintable(g_lastError));
}

void blockAutomaticallyLocked(const QString &message)
{
    g_blockE0 = true;
    g_patchFailed = true;
    g_lastError = message;
    g_captured = false;
    g_capturedSocId.clear();
    g_state = CaptureState::Blocked;
    LOGE("automatic SoC-ID cert blocked: %s", qPrintable(message));
}

void consumeReadLocked(void *context, const unsigned char *buffer, int bytesRead)
{
    if (g_state == CaptureState::Idle || g_state == CaptureState::Done ||
            g_state == CaptureState::Failed || g_state == CaptureState::Blocked ||
            g_state == CaptureState::Processing || context != g_deviceContext ||
            !buffer || bytesRead <= 0) {
        return;
    }

    g_accum.append(reinterpret_cast<const char *>(buffer), bytesRead);

    if (g_state == CaptureState::WaitHwEcho) {
        if (g_accum.isEmpty()) {
            return;
        }
        const quint8 echo = static_cast<quint8>(g_accum.at(0));
        g_accum.remove(0, 1);
        if (echo == 0xFD) {
            g_state = CaptureState::WaitHwCode;
        } else {
            resetCaptureLocked();
            return;
        }
    }

    if (g_state == CaptureState::WaitHwCode) {
        if (g_accum.size() < 2) {
            return;
        }
        g_hwcode = static_cast<int>(readBe16(g_accum, 0));
        g_accum.remove(0, 2);
        g_state = CaptureState::WaitHwStatus;
    }

    if (g_state == CaptureState::WaitHwStatus) {
        if (g_accum.size() < 2) {
            return;
        }
        const quint16 status = readBe16(g_accum, 0);
        g_accum.clear();
        if (status <= 0xFF) {
            g_hwcodeValid = true;
            LOGI("automatic SoC-ID hook captured live 0xFD hwcode=0x%04x status=0x%04x",
                 static_cast<unsigned int>(g_hwcode), static_cast<unsigned int>(status));
        } else {
            g_hwcodeValid = false;
            LOGE("automatic SoC-ID hook saw 0xFD hwcode status=0x%04x",
                 static_cast<unsigned int>(status));
        }
        resetCaptureLocked();
        return;
    }

    if (g_state == CaptureState::WaitEcho) {
        if (g_accum.isEmpty()) {
            return;
        }
        const char echo = g_accum.at(0);
        g_accum.remove(0, 1);
        if (static_cast<quint8>(echo) == 0xE7) {
            g_state = CaptureState::WaitLength;
        } else {
            resetCaptureLocked();
            return;
        }
    }

    if (g_state == CaptureState::WaitLength) {
        if (g_accum.size() < 4) {
            return;
        }
        const quint32 length = readBe32(g_accum, 0);
        g_accum.remove(0, 4);
        if (length == 0x20) {
            g_state = CaptureState::WaitSocId;
        } else {
            resetCaptureLocked();
            return;
        }
    }

    if (g_state == CaptureState::WaitSocId) {
        if (g_accum.size() < 0x20) {
            return;
        }
        g_pendingSocId = g_accum.left(0x20);
        g_accum.clear();
        g_state = CaptureState::WaitE7Status;
    }

    if (g_state == CaptureState::WaitE7Status) {
        if (g_accum.size() < 2) {
            return;
        }
        const quint16 status = readBe16(g_accum, 0);
        g_accum.clear();
        if (status <= 0xFF) {
            g_state = CaptureState::FollowupPending;
        } else {
            failCaptureLocked(QStringLiteral("live 0xE7 SOC_ID status 0x%1 rejected")
                              .arg(status, 4, 16, QLatin1Char('0')));
        }
    }
}

bool rawWriteAll(ModulePatch *patch, void *context, const QByteArray &data,
                 int timeout, QString *error)
{
    int offset = 0;
    while (offset < data.size()) {
        const int written = callOriginalWrite(
                patch, context,
                reinterpret_cast<const unsigned char *>(data.constData() + offset),
                data.size() - offset, timeout);
        if (written <= 0) {
            *error = QStringLiteral("transport write returned %1 at offset %2/%3")
                    .arg(written).arg(offset).arg(data.size());
            return false;
        }
        offset += written;
    }
    return true;
}

bool rawReadExact(ModulePatch *patch, void *context, int length,
                  QByteArray *out, int timeout, QString *error)
{
    QByteArray result;
    while (result.size() < length) {
        unsigned char buffer[64];
        const int want = qMin(length - result.size(), static_cast<int>(sizeof(buffer)));
        const int got = callOriginalRead(patch, context, buffer, want, timeout);
        if (got <= 0) {
            *error = QStringLiteral("transport read returned %1 at %2/%3 bytes")
                    .arg(got).arg(result.size()).arg(length);
            return false;
        }
        result.append(reinterpret_cast<const char *>(buffer), got);
    }
    *out = result;
    return true;
}

bool injectedD1Read32(ModulePatch *patch, void *context, quint32 address,
                      quint32 *value, int timeout, QString *error)
{
    QString stage;
    QByteArray received;
    const QByteArray command(1, static_cast<char>(0xD1));
    stage = QStringLiteral("command 0xD1 echo");
    if (!rawWriteAll(patch, context, command, timeout, error) ||
            !rawReadExact(patch, context, 1, &received, timeout, error) ||
            received != command) {
        if (error->isEmpty()) {
            *error = QStringLiteral("%1 echo mismatch: %2")
                    .arg(stage, QString::fromLatin1(hexPreview(received)));
        }
        return false;
    }

    stage = QStringLiteral("address echo");
    const QByteArray addrBytes = be32Bytes(address);
    if (!rawWriteAll(patch, context, addrBytes, timeout, error) ||
            !rawReadExact(patch, context, 4, &received, timeout, error) ||
            received != addrBytes) {
        if (error->isEmpty()) {
            *error = QStringLiteral("%1 mismatch at 0x%2: %3")
                    .arg(stage).arg(address, 8, 16, QLatin1Char('0'))
                    .arg(QString::fromLatin1(hexPreview(received)));
        }
        return false;
    }

    stage = QStringLiteral("count echo");
    const QByteArray countBytes = be32Bytes(1);
    if (!rawWriteAll(patch, context, countBytes, timeout, error) ||
            !rawReadExact(patch, context, 4, &received, timeout, error) ||
            received != countBytes) {
        if (error->isEmpty()) {
            *error = QStringLiteral("%1 mismatch at 0x%2: %3")
                    .arg(stage).arg(address, 8, 16, QLatin1Char('0'))
                    .arg(QString::fromLatin1(hexPreview(received)));
        }
        return false;
    }

    stage = QStringLiteral("status1");
    if (!rawReadExact(patch, context, 2, &received, timeout, error)) {
        *error = QStringLiteral("%1 read failed at 0x%2: %3")
                .arg(stage).arg(address, 8, 16, QLatin1Char('0')).arg(*error);
        return false;
    }
    const quint16 status1 = readBe16(received, 0);
    if (status1 > 0xFF) {
        *error = QStringLiteral("0xD1 status1=0x%1 at 0x%2")
                .arg(status1, 4, 16, QLatin1Char('0'))
                .arg(address, 8, 16, QLatin1Char('0'));
        return false;
    }

    stage = QStringLiteral("data");
    if (!rawReadExact(patch, context, 4, &received, timeout, error)) {
        *error = QStringLiteral("%1 read failed at 0x%2: %3")
                .arg(stage).arg(address, 8, 16, QLatin1Char('0')).arg(*error);
        return false;
    }
    const quint32 sample = readBe32(received, 0);

    stage = QStringLiteral("status2");
    if (!rawReadExact(patch, context, 2, &received, timeout, error)) {
        *error = QStringLiteral("%1 read failed at 0x%2: %3")
                .arg(stage).arg(address, 8, 16, QLatin1Char('0')).arg(*error);
        return false;
    }
    const quint16 status2 = readBe16(received, 0);
    if (status2 > 0xFF) {
        *error = QStringLiteral("0xD1 status2=0x%1 at 0x%2")
                .arg(status2, 4, 16, QLatin1Char('0'))
                .arg(address, 8, 16, QLatin1Char('0'));
        return false;
    }

    *value = sample;
    return true;
}

bool readEfuses(ModulePatch *patch, void *context, int timeout,
                quint32 *v60, quint32 *v120, quint32 *v130, quint32 *v10810,
                QString *error)
{
    if (!injectedD1Read32(patch, context, kEfuse60Addr, v60, timeout, error)) {
        *error = QStringLiteral("EFUSE_60 @0x11c10060: %1").arg(*error);
        return false;
    }
    if (!injectedD1Read32(patch, context, kEfuse120Addr, v120, timeout, error)) {
        *error = QStringLiteral("EFUSE_120 @0x11c10120: %1").arg(*error);
        return false;
    }
    if (!injectedD1Read32(patch, context, kEfuse130Addr, v130, timeout, error)) {
        *error = QStringLiteral("EFUSE_130 @0x11c10130: %1").arg(*error);
        return false;
    }
    if (!injectedD1Read32(patch, context, kEfuse10810Addr, v10810, timeout, error)) {
        *error = QStringLiteral("EFUSE_10810 @0x11c10810: %1").arg(*error);
        return false;
    }
    return true;
}

QString explicitBootromPath()
{
    const QByteArray env_path = qgetenv("SPFLASH_BOOTROM_PATH");
    if (env_path.isEmpty()) {
        return QString();
    }
    const QString path = QDir::cleanPath(QString::fromLocal8Bit(env_path));
    return QFileInfo(path).isFile() ? path : QString();
}

QString findLocalBootrom(int hwcode, bool hwcode_valid)
{
    const QString env_path = explicitBootromPath();
    if (!env_path.isEmpty()) {
        return env_path;
    }

    QStringList names;
    if (hwcode_valid && hwcode >= 0) {
        const QString hex = QStringLiteral("%1").arg(hwcode, 4, 16, QLatin1Char('0'));
        names << QStringLiteral("bootrom_%1.bin").arg(hex)
              << QStringLiteral("bootrom_%1.img").arg(hex)
              << QStringLiteral("bootrom_0x%1.bin").arg(hex)
              << QStringLiteral("bootrom_0x%1.img").arg(hex);
    }
    names << QStringLiteral("bootrom.bin")
          << QStringLiteral("bootrom.img")
          << QStringLiteral("BootROM.bin")
          << QStringLiteral("BOOTROM.bin");

    const QString app_dir = QCoreApplication::applicationDirPath();
    const QStringList dirs {
        app_dir,
        QDir(app_dir).filePath(QStringLiteral("Libs")),
        QDir::currentPath(),
        QDir(QDir::currentPath()).filePath(QStringLiteral("Libs")),
        QDir::cleanPath(app_dir + QStringLiteral("/../../Libs")),
    };
    for (const QString &dir : dirs) {
        for (const QString &name : names) {
            const QString path = QDir(dir).filePath(name);
            if (QFileInfo(path).isFile()) {
                return QDir::cleanPath(path);
            }
        }
    }
    return QString();
}

void performE7Followup(ModulePatch *patch, void *context, const QByteArray &soc_id)
{
    int timeout = 2000;
    int hwcode = -1;
    bool hwcode_valid = false;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        timeout = g_lastTimeout > 0 ? g_lastTimeout : 2000;
        hwcode = g_hwcode;
        hwcode_valid = g_hwcodeValid;
    }

    LOGI("automatic SoC-ID followup: injecting read-only 0xD1 eFuse reads after 0xE7 status "
         "(timeout=%d)", timeout);

    quint32 efuse60 = 0;
    quint32 efuse120 = 0;
    quint32 efuse130 = 0;
    quint32 efuse10810 = 0;
    QString error;
    if (!readEfuses(patch, context, timeout, &efuse60, &efuse120, &efuse130,
                    &efuse10810, &error)) {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: "
                "live read-only 0xD1 eFuse read failed (%1). No 0xE0 was sent. "
                "Supply a cert manually in Security Mode > Certification File.")
                .arg(error);
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }
    LOGI("live BROM eFuse reads: EFUSE_60=0x%08x EFUSE_120=0x%08x "
         "EFUSE_130=0x%08x EFUSE_10810=0x%08x",
         static_cast<unsigned int>(efuse60), static_cast<unsigned int>(efuse120),
         static_cast<unsigned int>(efuse130), static_cast<unsigned int>(efuse10810));

    QStringList precondition_errors;
    if (efuse60 & (1u << 17)) {
        precondition_errors << QStringLiteral("EFUSE_60 bit17 != 0");
    }
    if (efuse60 & (1u << 15)) {
        precondition_errors << QStringLiteral("EFUSE_60 bit15 != 0");
    }
    if (efuse130 & 3u) {
        precondition_errors << QStringLiteral("EFUSE_130 low2 != 0 (slot A0 precondition)");
    }
    if (efuse130 & (1u << 4)) {
        precondition_errors << QStringLiteral("EFUSE_130 bit4 != 0");
    }
    if (!precondition_errors.isEmpty()) {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: "
                "eFuse precondition failure (%1). No 0xE0 was sent. "
                "Supply a cert manually in Security Mode > Certification File.")
                .arg(precondition_errors.join(QStringLiteral("; ")));
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }

    bool use_ver2 = false;
    if (efuse10810 == 1u) {
        use_ver2 = false;
    } else if (efuse10810 == 0xFFFFFFFFu) {
        use_ver2 = true;
    } else {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: "
                "EFUSE_10810=0x%1 is neither 1 (final) nor 0xffffffff (ver2). "
                "No 0xE0 was sent. Supply a cert manually in Security Mode > Certification File.")
                .arg(efuse10810, 8, 16, QLatin1Char('0'));
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }
    const QString profile = use_ver2 ? QStringLiteral("ver2") : QStringLiteral("final");
    LOGI("eFuse profile decision: EFUSE_10810=0x%08x -> profile=%s",
         static_cast<unsigned int>(efuse10810), qPrintable(profile));

    const QString template_path = SocIdCertBuilder::findDefaultTemplate(use_ver2, &error);
    if (template_path.isEmpty()) {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: %1. "
                "No 0xE0 was sent. Supply a cert manually in Security Mode > Certification File.")
                .arg(error);
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }
    QFile template_file(template_path);
    if (!template_file.open(QIODevice::ReadOnly)) {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: "
                "cannot open cert template '%1': %2. No 0xE0 was sent. "
                "Supply a cert manually in Security Mode > Certification File.")
                .arg(template_path, template_file.errorString());
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }
    const QByteArray template_blob = template_file.readAll();
    template_file.close();
    if (!SocIdCertBuilder::validateTemplateProfile(template_blob, use_ver2, &error)) {
        const QString message = QStringLiteral(
                "SPFlash cannot mint a target-specific cert package for this device: %1. "
                "No 0xE0 was sent. Supply a cert manually in Security Mode > Certification File.")
                .arg(error);
        std::lock_guard<std::mutex> lock(g_mutex);
        blockAutomaticallyLocked(message);
        return;
    }

    QString target_name;
    bool live_verified = false;
    const bool known_supported = hwcode_valid &&
            SocIdTargetMinter::isKnownSupportedHwcode(
                static_cast<quint16>(hwcode), &target_name, &live_verified);
    const QString explicit_bootrom = explicitBootromPath();
    const QString local_bootrom = !explicit_bootrom.isEmpty()
            ? explicit_bootrom
            : (!known_supported ? findLocalBootrom(hwcode, hwcode_valid) : QString());

    QByteArray target_slot;
    QString target_source;
    if (!local_bootrom.isEmpty()) {
        QFile bootrom_file(local_bootrom);
        if (!bootrom_file.open(QIODevice::ReadOnly)) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: "
                    "cannot open local target BootROM '%1': %2. No 0xE0 was sent. "
                    "Supply a cert manually in Security Mode > Certification File.")
                    .arg(local_bootrom, bootrom_file.errorString());
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        const QByteArray bootrom = bootrom_file.readAll();
        bootrom_file.close();
        const BootromScanResult scan = SocIdTargetMinter::scanBootrom(bootrom);
        LOGI("local target BootROM: path=%s size=%d sha256=%s features: "
             "MMM=%d sel5_sub5=%d sel5_sub7=%d verifier_sub7=%d bit7_keyrec=%d "
             "gate_707b=%d sentinel=%d key_table_base=0x%x key_slots=%d",
             qPrintable(local_bootrom), bootrom.size(),
             qPrintable(SocIdCertBuilder::sha256Hex(bootrom)),
             scan.mmm_magic ? 1 : 0, scan.sel5_parser_sub5 ? 1 : 0,
             scan.sel5_parser_sub7 ? 1 : 0, scan.sel5_verifier_sub7 ? 1 : 0,
             scan.block4_bit7_rom_keyrec ? 1 : 0, scan.fuse_gate_707b ? 1 : 0,
             scan.sentinel_both ? 1 : 0, scan.key_table_base, scan.key_slots);
        if (!scan.candidate_selector5_sub7 || !scan.fuse_gate_707b ||
                scan.key_table_base < 0) {
            const QString message = SocIdTargetMinter::describeUnsupportedBootrom(
                    scan, hwcode_valid ? static_cast<quint16>(hwcode) : 0);
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        target_slot = bootrom.mid(scan.key_table_base, 0x20C);
        if (!SocIdTargetMinter::validateRomSlot(target_slot, &error)) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: "
                    "local target BootROM slot A0 invalid (%1). No 0xE0 was sent. "
                    "Supply a cert manually in Security Mode > Certification File.")
                    .arg(error);
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        target_source = QStringLiteral("local-bootrom:%1 sha256=%2 slot_offset=0x%3")
                .arg(local_bootrom, SocIdCertBuilder::sha256Hex(bootrom))
                .arg(scan.key_table_base, 0, 16);
    } else {
        if (!hwcode_valid) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: "
                    "live 0xFD hwcode was not captured and no local target BootROM file was found "
                    "(set SPFLASH_BOOTROM_PATH or place bootrom.bin / bootrom_<hwcode>.bin beside "
                    "SPFlashToolV6.exe or in Libs). No 0xE0 was sent. "
                    "Supply a cert manually in Security Mode > Certification File.");
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        if (!known_supported) {
            const QString message = SocIdTargetMinter::describeUnsupportedHwcode(
                    static_cast<quint16>(hwcode));
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        target_slot = SocIdTargetMinter::knownCandidateSlotA0();
        target_source = QStringLiteral("known-candidate:%1 hwcode=0x%2 live_verified=%3 "
                                       "shared_slot_A0")
                .arg(target_name)
                .arg(hwcode, 4, 16, QLatin1Char('0'))
                .arg(live_verified ? QStringLiteral("true") : QStringLiteral("false"));
        if (!live_verified) {
            LOGI("target hwcode=0x%04x (%s) is a static selector-5 candidate sharing the "
                 "known slot A0; no live/emulator proof for this BootROM",
                 static_cast<unsigned int>(hwcode), qPrintable(target_name));
        }
    }
    LOGI("target slot A0: source=%s keyrec_sha256=%s modulus_sha256=%s",
         qPrintable(target_source),
         qPrintable(SocIdCertBuilder::sha256Hex(target_slot)),
         qPrintable(SocIdCertBuilder::sha256Hex(target_slot.mid(0x10C, 0x100))));

    QByteArray cert;
    QString cert_mode;
    if (SocIdTargetMinter::templateEmbedsRomSlot(template_blob, target_slot)) {
        cert_mode = QStringLiteral("token-patch");
        LOGI("cert path: template already embeds target ROM slot A0; token-only patch");
        cert = SocIdCertBuilder::patchCertPackage(template_path, soc_id, &error);
        if (cert.isEmpty()) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: %1. "
                    "No 0xE0 was sent. Supply a cert manually in Security Mode > Certification File.")
                    .arg(error);
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
    } else {
        cert_mode = QStringLiteral("mint");
        LOGI("cert path: template ROM slot differs from target slot; minting fresh "
             "constrained K1/K2/K3 package in-process");
        if (!SocIdTargetMinter::mintPackage(template_blob, target_slot, soc_id,
                                            &cert, &error)) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: %1. "
                    "No 0xE0 was sent. Supply a cert manually in Security Mode > Certification File.")
                    .arg(error);
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
    }

    {
        QFile file(g_outCertPath);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: "
                    "cannot rewrite temporary cert '%1': %2. No 0xE0 was sent. "
                    "Supply a cert manually in Security Mode > Certification File.")
                    .arg(g_outCertPath, file.errorString());
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        if (file.write(cert) != cert.size() || !file.flush()) {
            const QString error_string = file.errorString();
            file.close();
            const QString message = QStringLiteral(
                    "SPFlash cannot mint a target-specific cert package for this device: "
                    "cannot write temporary cert '%1': %2. No 0xE0 was sent. "
                    "Supply a cert manually in Security Mode > Certification File.")
                    .arg(g_outCertPath, error_string);
            std::lock_guard<std::mutex> lock(g_mutex);
            blockAutomaticallyLocked(message);
            return;
        }
        file.close();
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_captured = true;
        g_capturedSocId = soc_id;
        g_patchFailed = false;
        g_blockE0 = false;
        g_e0Intercepted = false;
        g_lastError.clear();
        g_state = CaptureState::Done;
    }

    const QByteArray soc_digest = QCryptographicHash::hash(
            soc_id, QCryptographicHash::Sha256).toHex();
    const QString hwcode_text = hwcode_valid
            ? QStringLiteral("0x%1").arg(hwcode, 4, 16, QLatin1Char('0'))
            : QStringLiteral("unknown");
    LOGI("auto-captured live 0xE7 SOC_ID from flash.dll: sha256=%s hwcode=%s "
         "profile=%s template=%s template_sha256=%s cert=%s sha256=%s xor16=0x%04x "
         "token_offset=0xa40 mode=%s target=%s",
         qPrintable(QString::fromLatin1(soc_digest)),
         qPrintable(hwcode_text),
         qPrintable(profile),
         qPrintable(template_path),
         qPrintable(SocIdCertBuilder::sha256Hex(template_blob)),
         qPrintable(g_outCertPath),
         qPrintable(SocIdCertBuilder::sha256Hex(cert)),
         static_cast<unsigned int>(SocIdCertBuilder::xor16Le(cert)),
         qPrintable(cert_mode),
         qPrintable(target_source));
}

ModulePatch *findPatchForCaller(void *return_address)
{
    const quintptr address = reinterpret_cast<quintptr>(return_address);
    for (ModulePatch &patch : g_patches) {
        if (address >= patch.base && address < patch.end) {
            return &patch;
        }
    }
#ifndef _WIN32
    if (g_patches.size() == 1) {
        return &g_patches[0];
    }
#endif
    return nullptr;
}

#ifdef _WIN32
int __fastcall hookReadWrapper(void *self, void *dummy, unsigned char *buf, int len, int timeout)
{
    (void)dummy;
    ModulePatch *patch = findPatchForCaller(_ReturnAddress());
#else
int hookReadWrapper(void *self, unsigned char *buf, int len, int timeout)
{
    ModulePatch *patch = findPatchForCaller(__builtin_return_address(0));
#endif
    if (!patch || !patch->original_read) {
        return -1;
    }
    const int result = callOriginalRead(patch, self, buf, len, timeout);
    if (result > 0 && buf) {
        bool do_followup = false;
        void *context = nullptr;
        QByteArray soc_id;
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            if (timeout > 0) {
                g_lastTimeout = timeout;
            }
            if (g_debugReads < 160) {
                ++g_debugReads;
                LOGI("hook BROM read: ret=%d state=%d first=%02x %02x %02x %02x",
                     result, static_cast<int>(g_state),
                     result > 0 ? buf[0] : 0, result > 1 ? buf[1] : 0,
                     result > 2 ? buf[2] : 0, result > 3 ? buf[3] : 0);
            }
            const quint8 first = static_cast<quint8>(buf[0]);
            if (g_autoArmed && self == g_handshakeContext &&
                    (g_expectA0Reply || g_expectFeReply)) {
                if (g_expectA0Reply) {
                    if (first == 0x5F) {
                        g_expectA0Reply = false;
                        g_protocolResolved = true;
                        g_preloader = false;
                        LOGI("wire handshake: 0xA0 -> 0x5F, BROM port confirmed");
                    } else if (first == 0x52) {
                        g_expectA0Reply = false;
                        g_expectFeReply = false;
                        g_protocolResolved = true;
                        g_preloader = true;
                        g_state = CaptureState::Idle;
                        g_accum.clear();
                        g_pendingSocId.clear();
                        LOGI("wire handshake: 0xA0 -> READY, preloader port confirmed; "
                             "automatic SoC-ID cert mint/use and 0xE0 suppressed");
                    }
                } else if (g_expectFeReply) {
                    g_expectFeReply = false;
                    if (first != 0xFE) {
                        g_protocolResolved = true;
                        g_preloader = true;
                        g_state = CaptureState::Idle;
                        g_accum.clear();
                        g_pendingSocId.clear();
                        LOGI("wire handshake: 0xFE -> 0x%02x (preloader version), "
                             "preloader port confirmed; automatic SoC-ID cert mint/use "
                             "and 0xE0 suppressed", static_cast<unsigned int>(first));
                    } else if (!g_preloader) {
                        g_protocolResolved = true;
                        LOGI("wire handshake: 0xFE -> 0xFE, BROM port confirmed");
                    }
                }
            }
            if (g_autoArmed && !g_preloader) {
                consumeReadLocked(self, buf, result);
                if (g_state == CaptureState::FollowupPending) {
                    do_followup = true;
                    context = g_deviceContext;
                    soc_id = g_pendingSocId;
                    g_state = CaptureState::Processing;
                }
            }
        }
        if (do_followup) {
            performE7Followup(patch, context, soc_id);
        }
    }
    return result;
}

#ifdef _WIN32
int __fastcall hookWriteWrapper(void *self, void *dummy,
                                const unsigned char *buf, int len, int timeout)
{
    (void)dummy;
    ModulePatch *patch = findPatchForCaller(_ReturnAddress());
#else
int hookWriteWrapper(void *self, const unsigned char *buf, int len, int timeout)
{
    ModulePatch *patch = findPatchForCaller(__builtin_return_address(0));
#endif
    if (!patch || !patch->original_write) {
        return -1;
    }
    if (buf && len == 1) {
        const quint8 cmd = static_cast<quint8>(buf[0]);
        std::lock_guard<std::mutex> lock(g_mutex);
        if (g_autoArmed && cmd == 0xE0) {
            if (g_preloader) {
                LOGI("hook BROM write: preloader session, blocked 0xE0 (no cert used)");
                return -1;
            }
            if (g_blockE0 || !g_captured) {
                g_e0Intercepted = true;
                if (g_lastError.isEmpty()) {
                    g_patchFailed = true;
                    g_lastError = QStringLiteral(
                            "SPFlash cannot mint a target-specific cert package for this device: "
                            "automatic SoC-ID cert was not completed before 0xE0. "
                            "No 0xE0 was sent. Supply a cert manually in Security Mode > "
                            "Certification File.");
                }
                LOGI("hook BROM write: BLOCKED 0xE0 before send (state=%d): %s",
                     static_cast<int>(g_state), qPrintable(g_lastError));
                return -1;
            }
        }
        if (g_autoArmed && cmd == 0xA0 && !g_protocolResolved &&
                g_state == CaptureState::Idle) {
            g_expectA0Reply = true;
            g_handshakeContext = self;
        } else if (g_autoArmed && cmd == 0xFE && !g_preloader) {
            g_expectFeReply = true;
            g_handshakeContext = self;
        }
    }
    const int result = callOriginalWrite(patch, self, buf, len, timeout);
    if (result > 0 && buf) {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (timeout > 0) {
            g_lastTimeout = timeout;
        }
        if (g_debugWrites < 160) {
            ++g_debugWrites;
            LOGI("hook BROM write: ret=%d state=%d first=%02x %02x %02x %02x",
                 result, static_cast<int>(g_state),
                 len > 0 ? buf[0] : 0, len > 1 ? buf[1] : 0,
                 len > 2 ? buf[2] : 0, len > 3 ? buf[3] : 0);
        }
        if (g_autoArmed && len == 1 && g_state == CaptureState::Idle && !g_preloader) {
            if (buf[0] == 0xFD) {
                g_deviceContext = self;
                g_accum.clear();
                g_pendingSocId.clear();
                g_hwcode = -1;
                g_hwcodeValid = false;
                g_state = CaptureState::WaitHwEcho;
            } else if (buf[0] == 0xE7) {
                g_deviceContext = self;
                g_accum.clear();
                g_pendingSocId.clear();
                g_state = CaptureState::WaitEcho;
            }
        }
    }
    return result;
}

#ifdef _WIN32
struct FlashModule {
    HMODULE module;
    BYTE *base;
    SIZE_T size;
};

std::vector<FlashModule> findFlashModules()
{
    std::vector<FlashModule> modules;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snapshot != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W entry;
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snapshot, &entry)) {
            do {
                const wchar_t *name = entry.szModule;
                const wchar_t *slash = wcsrchr(name, L'\\');
                if (slash) {
                    name = slash + 1;
                }
                if (_wcsicmp(name, L"flash.dll") == 0) {
                    FlashModule item;
                    item.module = reinterpret_cast<HMODULE>(entry.modBaseAddr);
                    item.base = reinterpret_cast<BYTE *>(entry.modBaseAddr);
                    item.size = entry.modBaseSize;
                    modules.push_back(item);
                }
            } while (Module32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    HMODULE main_module = GetModuleHandleW(L"flash.dll");
    if (main_module) {
        const bool found = std::any_of(modules.begin(), modules.end(),
                [main_module](const FlashModule &item) { return item.module == main_module; });
        if (!found) {
            MODULEINFO info;
            std::memset(&info, 0, sizeof(info));
            GetModuleInformation(GetCurrentProcess(), main_module, &info, sizeof(info));
            FlashModule item;
            item.module = main_module;
            item.base = static_cast<BYTE *>(info.lpBaseOfDll);
            item.size = info.SizeOfImage;
            if (!item.base) {
                item.base = reinterpret_cast<BYTE *>(main_module);
            }
            modules.push_back(item);
        }
    }
    return modules;
}

BYTE *makeTrampoline(BYTE *function)
{
    BYTE *trampoline = static_cast<BYTE *>(VirtualAlloc(
            nullptr, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!trampoline) {
        return nullptr;
    }
    std::memcpy(trampoline, function, 5);
    trampoline[5] = 0xE9;
    const qintptr return_offset = reinterpret_cast<qintptr>(function + 5) -
            reinterpret_cast<qintptr>(trampoline + 10);
    const qint32 relative = static_cast<qint32>(return_offset);
    std::memcpy(trampoline + 6, &relative, sizeof(relative));
    FlushInstructionCache(GetCurrentProcess(), trampoline, 10);
    return trampoline;
}

bool patchWrapper(BYTE *function, void *hook, BYTE **trampoline_out)
{
    static const BYTE expected[5] = {0x55, 0x8B, 0xEC, 0x6A, 0xFF};
    if (std::memcmp(function, expected, sizeof(expected)) != 0) {
        return false;
    }
    BYTE *trampoline = makeTrampoline(function);
    if (!trampoline) {
        return false;
    }

    DWORD old_protect = 0;
    if (!VirtualProtect(function, 5, PAGE_EXECUTE_READWRITE, &old_protect)) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
        return false;
    }
    function[0] = 0xE9;
    const qintptr hook_offset = reinterpret_cast<qintptr>(hook) -
            reinterpret_cast<qintptr>(function + 5);
    const qint32 relative = static_cast<qint32>(hook_offset);
    std::memcpy(function + 1, &relative, sizeof(relative));
    DWORD ignored = 0;
    VirtualProtect(function, 5, old_protect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), function, 5);
    *trampoline_out = trampoline;
    return true;
}
#else
struct LinuxFlashRange {
    quintptr base = 0;
    quintptr end = 0;
};

int collectFlashPhdr(struct dl_phdr_info *info, size_t, void *data)
{
    if (!info || !info->dlpi_name || !info->dlpi_name[0]) {
        return 0;
    }
    if (!std::strstr(info->dlpi_name, "libflash")) {
        return 0;
    }
    auto *range = static_cast<LinuxFlashRange *>(data);
    quintptr lo = UINTPTR_MAX;
    quintptr hi = 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) {
            continue;
        }
        const quintptr seg_start = static_cast<quintptr>(info->dlpi_addr + ph.p_vaddr);
        const quintptr seg_end = seg_start + static_cast<quintptr>(ph.p_memsz);
        if (seg_start < lo) {
            lo = seg_start;
        }
        if (seg_end > hi) {
            hi = seg_end;
        }
    }
    if (lo < hi) {
        range->base = lo;
        range->end = hi;
        return 1;
    }
    return 0;
}

bool setSlotWritable(void **slot, bool writable)
{
    const long page_size_raw = sysconf(_SC_PAGESIZE);
    const quintptr page_size = page_size_raw > 0 ? static_cast<quintptr>(page_size_raw) : 4096u;
    const quintptr start = reinterpret_cast<quintptr>(slot) & ~(page_size - 1u);
    const quintptr end = (reinterpret_cast<quintptr>(slot + 1) + page_size - 1u) & ~(page_size - 1u);
    const int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
    return mprotect(reinterpret_cast<void *>(start), end - start, prot) == 0;
}

bool g_ioctlPatched = false;

int hookLibflashIoctl(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);

    const int ret = ::ioctl(fd, request, arg);
    if (ret < 0 && (request == TIOCCBRK || request == TIOCMBIS)) {
        const int err = errno;
        if (err == EOPNOTSUPP || err == ENOTTY || err == EINVAL) {
            LOGI("ignoring unsupported serial ioctl 0x%lx on fd=%d (errno=%d: %s)",
                 request, fd, err, std::strerror(err));
            errno = 0;
            return 0;
        }
    }
    return ret;
}

int patchLibflashIoctlPhdr(struct dl_phdr_info *info, size_t, void *)
{
    if (!info || !info->dlpi_name || !std::strstr(info->dlpi_name, "libflash")) {
        return 0;
    }

    const ElfW(Dyn) *dyn = nullptr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn) *>(info->dlpi_addr + ph.p_vaddr);
            break;
        }
    }
    if (!dyn) {
        return 0;
    }

    const char *strtab = nullptr;
    const ElfW(Sym) *symtab = nullptr;
    const ElfW(Rela) *jmprel = nullptr;
    ElfW(Xword) pltrelsz = 0;
    ElfW(Sword) pltrel_type = 0;

    auto resolveDynPtr = [info](ElfW(Addr) ptr) -> ElfW(Addr) {
        return ptr >= static_cast<ElfW(Addr)>(info->dlpi_addr)
                ? ptr
                : static_cast<ElfW(Addr)>(info->dlpi_addr) + ptr;
    };

    for (; dyn->d_tag != DT_NULL; ++dyn) {
        switch (dyn->d_tag) {
        case DT_STRTAB:
            strtab = reinterpret_cast<const char *>(resolveDynPtr(dyn->d_un.d_ptr));
            break;
        case DT_SYMTAB:
            symtab = reinterpret_cast<const ElfW(Sym) *>(resolveDynPtr(dyn->d_un.d_ptr));
            break;
        case DT_JMPREL:
            jmprel = reinterpret_cast<const ElfW(Rela) *>(resolveDynPtr(dyn->d_un.d_ptr));
            break;
        case DT_PLTRELSZ:
            pltrelsz = dyn->d_un.d_val;
            break;
        case DT_PLTREL:
            pltrel_type = static_cast<ElfW(Sword)>(dyn->d_un.d_val);
            break;
        default:
            break;
        }
    }

    if (!strtab || !symtab || !jmprel || pltrel_type != DT_RELA || pltrelsz == 0) {
        return 0;
    }

    const size_t count = static_cast<size_t>(pltrelsz) / sizeof(ElfW(Rela));
    for (size_t i = 0; i < count; ++i) {
        const ElfW(Rela) &rela = jmprel[i];
        const unsigned long sym_idx = ELF64_R_SYM(rela.r_info);
        const char *sym_name = strtab + symtab[sym_idx].st_name;
        if (std::strcmp(sym_name, "ioctl") == 0) {
            void **slot = reinterpret_cast<void **>(info->dlpi_addr + rela.r_offset);
            if (setSlotWritable(slot, true)) {
                *slot = reinterpret_cast<void *>(&hookLibflashIoctl);
                g_ioctlPatched = true;
                LOGI("patched libflash ioctl GOT slot %p -> %p", slot, *slot);
            }
            return 1;
        }
    }
    return 0;
}

void ensureLinuxTransportWorkaroundLocked()
{
    if (g_ioctlPatched) {
        return;
    }
    dl_iterate_phdr(patchLibflashIoctlPhdr, nullptr);
}
#endif

} // namespace

void BromSocIdHook::setError(QString *error, const QString &message)
{
    if (error) {
        *error = message;
    }
}

bool BromSocIdHook::install(const QString &out_cert_path,
                            QString *error)
{
    if (out_cert_path.isEmpty()) {
        setError(error, QStringLiteral("automatic SoC-ID hook requires a cert path"));
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
#ifndef _WIN32
        ensureLinuxTransportWorkaroundLocked();
#endif
        g_outCertPath = out_cert_path;
        g_captured = false;
        g_capturedSocId.clear();
        g_patchFailed = false;
        g_blockE0 = true;
        g_e0Intercepted = false;
        g_autoArmed = true;
        g_preloader = false;
        g_protocolResolved = false;
        g_expectA0Reply = false;
        g_expectFeReply = false;
        g_handshakeContext = nullptr;
        g_lastError.clear();
        g_debugWrites = 0;
        g_debugReads = 0;
        g_hwcode = -1;
        g_hwcodeValid = false;
        g_pendingSocId.clear();
        g_lastTimeout = 2000;
        resetCaptureLocked();
    }

    if (g_hooksInstalled) {
        return true;
    }

#ifdef _WIN32
    const std::vector<FlashModule> modules = findFlashModules();
    if (modules.empty()) {
        setError(error, QStringLiteral("flash.dll is not loaded"));
        return false;
    }

    for (const FlashModule &module : modules) {
        BYTE *base = module.base;
        BYTE *read_wrapper = base + kFlashReadWrapperRva;
        BYTE *write_wrapper = base + kFlashWriteWrapperRva;
        BYTE *read_trampoline = nullptr;
        BYTE *write_trampoline = nullptr;
        if (!patchWrapper(read_wrapper, reinterpret_cast<void *>(&hookReadWrapper),
                          &read_trampoline)) {
            setError(error, QStringLiteral("flash.dll read wrapper signature mismatch at %1")
                      .arg(QString::number(reinterpret_cast<quintptr>(read_wrapper), 16)));
            return false;
        }
        if (!patchWrapper(write_wrapper, reinterpret_cast<void *>(&hookWriteWrapper),
                          &write_trampoline)) {
            setError(error, QStringLiteral("flash.dll write wrapper signature mismatch at %1")
                      .arg(QString::number(reinterpret_cast<quintptr>(write_wrapper), 16)));
            return false;
        }
        ModulePatch patch;
        patch.module = module.module;
        patch.base = reinterpret_cast<quintptr>(base);
        patch.end = patch.base + module.size;
        patch.original_read = reinterpret_cast<ReadWrapperFn>(read_trampoline);
        patch.original_write = reinterpret_cast<WriteWrapperFn>(write_trampoline);
        g_patches.push_back(patch);
        LOGI("automatic SoC-ID hook installed: flash=%p read=%p trampoline=%p write=%p trampoline=%p",
             base, read_wrapper, read_trampoline, write_wrapper, write_trampoline);
    }
    LOGI("automatic SoC-ID hook patched %u flash.dll module(s)",
         static_cast<unsigned int>(g_patches.size()));
#else
    Dl_info dl_info;
    std::memset(&dl_info, 0, sizeof(dl_info));
    const char *lib_name = "libflash.1.0.0.so";
    if (dladdr(reinterpret_cast<void *>(&flashtool_create_session), &dl_info) != 0 &&
            dl_info.dli_fname && dl_info.dli_fname[0]) {
        lib_name = dl_info.dli_fname;
    }
    void *handle = dlopen(lib_name, RTLD_NOLOAD | RTLD_LAZY);
    if (!handle) {
        handle = dlopen(lib_name, RTLD_LAZY);
    }
    if (!handle) {
        setError(error, QStringLiteral("cannot open %1 for TransportCom vtable hook")
                 .arg(QString::fromLocal8Bit(lib_name)));
        return false;
    }

    void **vtable_raw = static_cast<void **>(dlsym(handle, "_ZTV12TransportCom"));
    void *orig_receive = dlsym(handle, "_ZN12TransportCom7receiveEPcii");
    void *orig_send = dlsym(handle, "_ZN12TransportCom4sendEPKcii");
    if (!vtable_raw || !orig_receive || !orig_send) {
        setError(error, QStringLiteral("libflash.1.0.0.so is missing TransportCom symbols"));
        return false;
    }

    void **receive_slot = nullptr;
    void **send_slot = nullptr;
    for (int idx = 2; idx < 24; ++idx) {
        if (!receive_slot && vtable_raw[idx] == orig_receive) {
            receive_slot = &vtable_raw[idx];
        } else if (!send_slot && vtable_raw[idx] == orig_send) {
            send_slot = &vtable_raw[idx];
        }
    }
    if (!receive_slot || !send_slot) {
        setError(error, QStringLiteral("TransportCom vtable slots for receive/send not found"));
        return false;
    }

    if (!setSlotWritable(receive_slot, true) || !setSlotWritable(send_slot, true)) {
        setError(error, QStringLiteral("mprotect failed for TransportCom vtable"));
        return false;
    }
    *receive_slot = reinterpret_cast<void *>(&hookReadWrapper);
    *send_slot = reinterpret_cast<void *>(&hookWriteWrapper);
    setSlotWritable(receive_slot, false);
    setSlotWritable(send_slot, false);

    LinuxFlashRange range;
    dl_iterate_phdr(collectFlashPhdr, &range);
    if (range.base == 0 && dl_info.dli_fbase) {
        range.base = reinterpret_cast<quintptr>(dl_info.dli_fbase);
        range.end = range.base + 0x400000u;
    }

    ModulePatch patch;
    patch.module = handle;
    patch.base = range.base;
    patch.end = range.end;
    patch.original_read = reinterpret_cast<ReadWrapperFn>(orig_receive);
    patch.original_write = reinterpret_cast<WriteWrapperFn>(orig_send);
    g_patches.push_back(patch);
    LOGI("automatic SoC-ID hook installed (Linux TransportCom vtable): lib=%s receive=%p send=%p",
         lib_name, orig_receive, orig_send);
#endif
    g_hooksInstalled = true;
    return true;
}

void BromSocIdHook::beginSession()
{
    std::lock_guard<std::mutex> lock(g_mutex);
#ifndef _WIN32
    ensureLinuxTransportWorkaroundLocked();
#endif
    g_autoArmed = false;
    g_preloader = false;
    g_protocolResolved = false;
    g_expectA0Reply = false;
    g_expectFeReply = false;
    g_handshakeContext = nullptr;
    g_e0Intercepted = false;
    g_patchFailed = false;
    g_captured = false;
    g_capturedSocId.clear();
    g_blockE0 = true;
    g_lastError.clear();
    g_debugWrites = 0;
    g_debugReads = 0;
    g_hwcode = -1;
    g_hwcodeValid = false;
    g_pendingSocId.clear();
    g_lastTimeout = 2000;
    g_state = CaptureState::Idle;
    g_deviceContext = nullptr;
    g_accum.clear();
}

bool BromSocIdHook::wasCaptured()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_captured;
}

QByteArray BromSocIdHook::capturedSocId()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_capturedSocId;
}

bool BromSocIdHook::patchFailed()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_patchFailed;
}

bool BromSocIdHook::e0Blocked()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_e0Intercepted;
}

bool BromSocIdHook::detectedPreloader()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_preloader;
}

QString BromSocIdHook::lastError()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_lastError;
}
