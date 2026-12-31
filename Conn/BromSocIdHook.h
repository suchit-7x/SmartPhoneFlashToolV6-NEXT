#ifndef BROMSOCIDHOOK_H
#define BROMSOCIDHOOK_H

#include <QByteArray>
#include <QString>

class BromSocIdHook
{
public:
    // Installs in-process 5-byte JMP detours on flash.dll's BROM transport
    // read/write wrappers. The hook captures the live 0xFD hwcode and 0xE7
    // SOC_ID, injects read-only 0xD1 eFuse reads after the 0xE7 status, selects
    // the final/ver2 profile from EFUSE_10810, and either token-patches the
    // matching template or mints a target-specific package. When the target is
    // unsupported or unreadable it blocks flash.dll's 0xE0 write before send.
    static bool install(const QString &out_cert_path,
                        QString *error = nullptr);

    // Reset transient hook state for every connection attempt, even when the
    // automatic path is not armed (manual cert sessions must not inherit it).
    static void beginSession();

    static bool wasCaptured();
    static QByteArray capturedSocId();
    static bool patchFailed();
    static bool e0Blocked();
    static bool detectedPreloader();
    static QString lastError();

private:
    static void setError(QString *error, const QString &message);
};

#endif // BROMSOCIDHOOK_H
