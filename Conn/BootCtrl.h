#ifndef BOOTCTRL_H
#define BOOTCTRL_H

#include <QByteArray>
#include <QString>

class BootCtrl
{
public:
    enum class Slot {
        A = 0,
        B = 1
    };

    static const int kOffset = 0x800;
    static const int kStructSize = 32;
    static const int kWriteSize = 0x820;

    static bool parse(const QByteArray &partition_data, QByteArray *bootctrl = nullptr);
    static Slot activeSlot(const QByteArray &bootctrl);
    static QString slotName(Slot slot);
    static QByteArray setActiveSlot(const QByteArray &bootctrl, Slot slot);
    static QByteArray buildWritePayload(const QByteArray &bootctrl, Slot slot);

private:
    static quint32 computeCrc32(const char *data, int length);
    static quint16 readLe16(const QByteArray &data, int offset);
    static quint32 readLe32(const QByteArray &data, int offset);
    static void writeLe16(QByteArray *data, int offset, quint16 value);
    static void writeLe32(QByteArray *data, int offset, quint32 value);
};

#endif // BOOTCTRL_H
