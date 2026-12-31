#ifndef SOCIDTARGETMINTER_H
#define SOCIDTARGETMINTER_H

#include <QByteArray>
#include <QString>
#include <QtGlobal>

struct BootromScanResult
{
    bool mmm_magic = false;
    bool sel5_parser_sub5 = false;
    bool sel5_parser_sub7 = false;
    bool sel5_verifier_sub7 = false;
    bool block4_bit7_rom_keyrec = false;
    bool fuse_gate_707b = false;
    bool sentinel_both = false;
    bool candidate_selector5_sub7 = false;
    int key_table_base = -1;
    int key_slots = 0;
};

class SocIdTargetMinter
{
public:
    struct SupportedTarget {
        quint16 hwcode;
        const char *name;
        bool live_verified;
    };

    static BootromScanResult scanBootrom(const QByteArray &bootrom);

    static bool validateRomSlot(const QByteArray &slot, QString *error = nullptr);

    static QByteArray swapRomModulus(const QByteArray &slot);

    // True when the template already carries the exact target ROM slot A0
    // bytes at the overlapping fake keyrec (0x1c4 header/exp and 0x2d0..0x3d0
    // limb-swapped modulus). Then a token-only patch is layout-equivalent to
    // minting; otherwise mintPackage() rewrites slot-derived bytes and signs.
    static bool templateEmbedsRomSlot(const QByteArray &template_blob,
                                      const QByteArray &target_slot);

    // All six selector-5/subtype-7 candidate BootROMs in the local matrix
    // (MT6789/MT6853/MT6855/MT6877/MT6893/MT6895) carry the same slot A0 RSA
    // public modulus. BROM 0xD1 reads of ROM are denied pre-SLA (0x1d08), so the
    // automatic fallback uses this vetted common slot A0 rather than a live
    // BootROM read. MT6789 is the only live-proven target; the other five are
    // static candidates.
    static QByteArray knownCandidateSlotA0();

    static bool isKnownSupportedHwcode(quint16 hwcode,
                                       QString *name = nullptr,
                                       bool *live_verified = nullptr);

    static bool mintPackage(const QByteArray &template_blob,
                            const QByteArray &target_slot,
                            const QByteArray &soc_id,
                            QByteArray *out_package,
                            QString *error = nullptr);

    static QString describeUnsupportedBootrom(const BootromScanResult &scan,
                                              quint16 hwcode);

    static QString describeUnsupportedHwcode(quint16 hwcode);
};

#endif // SOCIDTARGETMINTER_H
