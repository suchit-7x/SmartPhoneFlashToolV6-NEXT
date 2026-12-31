#include "BootCtrl.h"

namespace {

const quint32 kBootCtrlMagic = 0x42414342u;
const int kSlot0Offset = 12;
const int kSlotStride = 2;
const int kReservedOffset = 20;
const int kCrcOffset = 28;

} // namespace

quint16 BootCtrl::readLe16(const QByteArray &data, int offset)
{
    return static_cast<quint16>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint16>(static_cast<quint8>(data.at(offset + 1))) << 8);
}

quint32 BootCtrl::readLe32(const QByteArray &data, int offset)
{
    return static_cast<quint32>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 1))) << 8) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 2))) << 16) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 3))) << 24);
}

void BootCtrl::writeLe16(QByteArray *data, int offset, quint16 value)
{
    (*data)[offset] = static_cast<char>(value & 0xFF);
    (*data)[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
}

void BootCtrl::writeLe32(QByteArray *data, int offset, quint32 value)
{
    (*data)[offset] = static_cast<char>(value & 0xFF);
    (*data)[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
    (*data)[offset + 2] = static_cast<char>((value >> 16) & 0xFF);
    (*data)[offset + 3] = static_cast<char>((value >> 24) & 0xFF);
}

quint32 BootCtrl::computeCrc32(const char *data, int length)
{
    quint32 crc = 0xFFFFFFFFu;
    for (int i = 0; i < length; ++i) {
        crc ^= static_cast<quint8>(data[i]);
        for (int bit = 0; bit < 8; ++bit) {
            const quint32 mask = static_cast<quint32>(-(static_cast<qint32>(crc & 1u)));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool BootCtrl::parse(const QByteArray &partition_data, QByteArray *bootctrl)
{
    if (partition_data.size() < kOffset + kStructSize) {
        return false;
    }
    const QByteArray candidate = partition_data.mid(kOffset, kStructSize);
    if (readLe32(candidate, 4) != kBootCtrlMagic) {
        return false;
    }
    const quint32 stored_crc = readLe32(candidate, kCrcOffset);
    const quint32 computed_crc = computeCrc32(candidate.constData(), kCrcOffset);
    if (stored_crc != computed_crc) {
        return false;
    }
    if (bootctrl) {
        *bootctrl = candidate;
    }
    return true;
}

BootCtrl::Slot BootCtrl::activeSlot(const QByteArray &bootctrl)
{
    const quint16 slot_a = readLe16(bootctrl, kSlot0Offset);
    const quint16 slot_b = readLe16(bootctrl, kSlot0Offset + kSlotStride);
    const quint16 priority_a = slot_a & 0x0Fu;
    const quint16 priority_b = slot_b & 0x0Fu;
    return priority_a >= priority_b ? Slot::A : Slot::B;
}

QString BootCtrl::slotName(Slot slot)
{
    return slot == Slot::B ? QStringLiteral("B") : QStringLiteral("A");
}

QByteArray BootCtrl::setActiveSlot(const QByteArray &bootctrl, Slot slot)
{
    QByteArray result = bootctrl;
    if (result.size() != kStructSize) {
        return QByteArray();
    }

    const int active_index = slot == Slot::B ? 1 : 0;
    const int other_index = active_index == 0 ? 1 : 0;
    const int active_offset = kSlot0Offset + active_index * kSlotStride;
    const int other_offset = kSlot0Offset + other_index * kSlotStride;

    const quint16 active_old = readLe16(result, active_offset);
    const quint16 active_new = static_cast<quint16>((active_old & 0xFE00u) | 0x007Fu);
    writeLe16(&result, active_offset, active_new);

    const quint16 other_old = readLe16(result, other_offset);
    const quint16 other_new = static_cast<quint16>((other_old & ~0x000Fu) | 0x000Eu);
    writeLe16(&result, other_offset, other_new);

    result[0] = '_';
    result[1] = slot == Slot::B ? 'b' : 'a';
    result[2] = '\0';
    result[3] = '\0';

    const quint32 crc = computeCrc32(result.constData(), kCrcOffset);
    writeLe32(&result, kCrcOffset, crc);
    return result;
}

QByteArray BootCtrl::buildWritePayload(const QByteArray &bootctrl, Slot slot)
{
    const QByteArray updated = setActiveSlot(bootctrl, slot);
    if (updated.size() != kStructSize) {
        return QByteArray();
    }
    QByteArray payload(kWriteSize, '\0');
    payload.replace(kOffset, kStructSize, updated);
    return payload;
}
