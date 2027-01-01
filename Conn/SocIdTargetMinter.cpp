#include "SocIdTargetMinter.h"

#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QStringList>

#include <algorithm>
#include <cstring>
#include <memory>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

struct bignum_st;
typedef struct bignum_st BIGNUM;
struct bignum_ctx;
typedef struct bignum_ctx BN_CTX;

const int kPackageSize = 0xB00;
const int kTokenOffset = 0xA40;
const int kTokenLength = 0x20;
const int kRomSlotSize = 0x20C;
const int kKeyTableStride = 0x20C;
const unsigned long kRsaExponent = 65537UL;

void setError(QString *error, const QString &message)
{
    if (error) {
        *error = message;
    }
}

quint32 readLe32(const QByteArray &data, int offset)
{
    return static_cast<quint32>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 1))) << 8) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 2))) << 16) |
            (static_cast<quint32>(static_cast<quint8>(data.at(offset + 3))) << 24);
}

quint16 readLe16(const QByteArray &data, int offset)
{
    return static_cast<quint16>(static_cast<quint8>(data.at(offset))) |
            (static_cast<quint16>(static_cast<quint8>(data.at(offset + 1))) << 8);
}

QByteArray readLe32Bytes(quint32 value)
{
    QByteArray out(4, '\0');
    out[0] = static_cast<char>(value & 0xFF);
    out[1] = static_cast<char>((value >> 8) & 0xFF);
    out[2] = static_cast<char>((value >> 16) & 0xFF);
    out[3] = static_cast<char>((value >> 24) & 0xFF);
    return out;
}

QByteArray sha256(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

QByteArray randomBytes(int count)
{
    QByteArray out(count, '\0');
    QRandomGenerator *generator = QRandomGenerator::system();
    int offset = 0;
    while (offset < count) {
        const quint32 value = generator->generate();
        for (int i = 0; i < 4 && offset < count; ++i, ++offset) {
            out[offset] = static_cast<char>((value >> (8 * i)) & 0xFF);
        }
    }
    return out;
}

bool containsBytes(const QByteArray &data, const char *needle, int needle_len, int from = 0)
{
    if (!needle || needle_len <= 0 || from < 0) {
        return false;
    }
    const int last = data.size() - needle_len;
    for (int i = from; i <= last; ++i) {
        if (std::memcmp(data.constData() + i, needle, static_cast<size_t>(needle_len)) == 0) {
            return true;
        }
    }
    return false;
}

int findBytes(const QByteArray &data, const char *needle, int needle_len, int from = 0)
{
    if (!needle || needle_len <= 0 || from < 0) {
        return -1;
    }
    const int last = data.size() - needle_len;
    for (int i = from; i <= last; ++i) {
        if (std::memcmp(data.constData() + i, needle, static_cast<size_t>(needle_len)) == 0) {
            return i;
        }
    }
    return -1;
}

bool containsParserSub7(const QByteArray &data)
{
    static const int pattern[] = {0x05, 0x28, -1, 0xD0, 0x07, 0x28, -1, 0xD0, 0x46, 0xF2, 0x35};
    const int length = sizeof(pattern) / sizeof(pattern[0]);
    const int last = data.size() - length;
    for (int i = 0; i <= last; ++i) {
        bool match = true;
        for (int j = 0; j < length; ++j) {
            if (pattern[j] >= 0 &&
                    static_cast<quint8>(data.at(i + j)) != static_cast<quint8>(pattern[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool isSubtypeByte(quint8 value)
{
    return value == 0x28 || value == 0x29;
}

bool containsVerifierSub7(const QByteArray &data)
{
    // \x02[\x28\x29].\xd0\x05[\x28\x29].\xd0\x06[\x28\x29].\xd0\x07[\x28\x29].\xd0\x46\xf2\x35
    const int length = 19;
    const int last = data.size() - length;
    for (int i = 0; i <= last; ++i) {
        const quint8 *p = reinterpret_cast<const quint8 *>(data.constData() + i);
        if (p[0] == 0x02 && isSubtypeByte(p[1]) && p[3] == 0xD0 &&
                p[4] == 0x05 && isSubtypeByte(p[5]) && p[7] == 0xD0 &&
                p[8] == 0x06 && isSubtypeByte(p[9]) && p[11] == 0xD0 &&
                p[12] == 0x07 && isSubtypeByte(p[13]) && p[15] == 0xD0 &&
                p[16] == 0x46 && p[17] == 0xF2 && p[18] == 0x35) {
            return true;
        }
    }
    return false;
}

void findKeyTable(const QByteArray &blob, int *base, int *slot_count)
{
    *base = -1;
    *slot_count = 0;
    static const char header[8] = {0x02, 0x00, 0x00, 0x00,
                                   static_cast<char>(0x80), 0x00, 0x00, 0x00};
    static const char exp[4] = {0x01, 0x00, 0x01, 0x00};
    const int limit = blob.size() - kKeyTableStride * 3;
    int pos = 0;
    while (pos < limit) {
        const int i = findBytes(blob, header, sizeof(header), pos);
        if (i < 0 || i >= limit) {
            break;
        }
        if (std::memcmp(blob.constData() + i + 0xC, exp, sizeof(exp)) != 0) {
            pos = i + 1;
            continue;
        }
        int count = 1;
        int j = i + kKeyTableStride;
        while (j + 0x10 <= blob.size()) {
            if (std::memcmp(blob.constData() + j, header, sizeof(header)) == 0 &&
                    std::memcmp(blob.constData() + j + 0xC, exp, sizeof(exp)) == 0) {
                ++count;
                j += kKeyTableStride;
            } else {
                break;
            }
        }
        if (count >= 4) {
            *base = i;
            *slot_count = count;
            return;
        }
        pos = i + 1;
    }
}

struct BnApi {
#ifdef _WIN32
    HMODULE module = nullptr;
#else
    void *module = nullptr;
#endif
    BIGNUM *(*BN_new)() = nullptr;
    void (*BN_free)(BIGNUM *) = nullptr;
    BIGNUM *(*BN_bin2bn)(const unsigned char *, int, BIGNUM *) = nullptr;
    int (*BN_bn2bin)(const BIGNUM *, unsigned char *) = nullptr;
    int (*BN_num_bits)(const BIGNUM *) = nullptr;
    int (*BN_set_word)(BIGNUM *, unsigned long) = nullptr;
    unsigned long (*BN_mod_word)(const BIGNUM *, unsigned long) = nullptr;
    int (*BN_add_word)(BIGNUM *, unsigned long) = nullptr;
    int (*BN_sub_word)(BIGNUM *, unsigned long) = nullptr;
    BIGNUM *(*BN_dup)(const BIGNUM *) = nullptr;
    int (*BN_copy)(BIGNUM *, const BIGNUM *) = nullptr;
    int (*BN_add)(BIGNUM *, const BIGNUM *, const BIGNUM *) = nullptr;
    int (*BN_sub)(BIGNUM *, const BIGNUM *, const BIGNUM *) = nullptr;
    int (*BN_mul)(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *) = nullptr;
    int (*BN_div)(BIGNUM *, BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *) = nullptr;
    int (*BN_cmp)(const BIGNUM *, const BIGNUM *) = nullptr;
    int (*BN_lshift)(BIGNUM *, const BIGNUM *, int) = nullptr;
    int (*BN_rshift1)(BIGNUM *, const BIGNUM *) = nullptr;
    int (*BN_mod_exp)(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *) = nullptr;
    BIGNUM *(*BN_mod_inverse)(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *) = nullptr;
    int (*BN_is_prime_ex)(const BIGNUM *, int, BN_CTX *, void *) = nullptr;
    int (*BN_gcd)(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *) = nullptr;
    BN_CTX *(*BN_CTX_new)() = nullptr;
    void (*BN_CTX_free)(BN_CTX *) = nullptr;

    template <typename T>
    bool resolve(T &fn, const char *name, QString *error)
    {
#ifdef _WIN32
        const FARPROC proc = GetProcAddress(module, name);
        const char *lib_name = "libeay32.dll";
#else
        void *const proc = dlsym(module, name);
        const char *lib_name = "libcrypto.so";
#endif
        if (!proc) {
            setError(error, QStringLiteral("%1 is missing required export %2")
                     .arg(QString::fromLatin1(lib_name), QString::fromLatin1(name)));
            return false;
        }
        fn = reinterpret_cast<T>(proc);
        return true;
    }

    bool load(QString *error)
    {
#ifdef _WIN32
        module = LoadLibraryW(L"libeay32.dll");
        if (!module) {
            setError(error, QStringLiteral("cannot load libeay32.dll for target key minting"));
            return false;
        }
#else
        static const char *const kCryptoLibs[] = {
            "libcrypto.so.3",
            "libcrypto.so",
            "libcrypto.so.1.1"
        };
        for (const char *lib_name : kCryptoLibs) {
            module = dlopen(lib_name, RTLD_LAZY | RTLD_LOCAL);
            if (module) {
                break;
            }
        }
        if (!module) {
            setError(error, QStringLiteral("cannot load libcrypto.so for target key minting"));
            return false;
        }
#endif
        return resolve(BN_new, "BN_new", error) &&
                resolve(BN_free, "BN_free", error) &&
                resolve(BN_bin2bn, "BN_bin2bn", error) &&
                resolve(BN_bn2bin, "BN_bn2bin", error) &&
                resolve(BN_num_bits, "BN_num_bits", error) &&
                resolve(BN_set_word, "BN_set_word", error) &&
                resolve(BN_mod_word, "BN_mod_word", error) &&
                resolve(BN_add_word, "BN_add_word", error) &&
                resolve(BN_sub_word, "BN_sub_word", error) &&
                resolve(BN_dup, "BN_dup", error) &&
                resolve(BN_copy, "BN_copy", error) &&
                resolve(BN_add, "BN_add", error) &&
                resolve(BN_sub, "BN_sub", error) &&
                resolve(BN_mul, "BN_mul", error) &&
                resolve(BN_div, "BN_div", error) &&
                resolve(BN_cmp, "BN_cmp", error) &&
                resolve(BN_lshift, "BN_lshift", error) &&
                resolve(BN_rshift1, "BN_rshift1", error) &&
                resolve(BN_mod_exp, "BN_mod_exp", error) &&
                resolve(BN_mod_inverse, "BN_mod_inverse", error) &&
                resolve(BN_is_prime_ex, "BN_is_prime_ex", error) &&
                resolve(BN_gcd, "BN_gcd", error) &&
                resolve(BN_CTX_new, "BN_CTX_new", error) &&
                resolve(BN_CTX_free, "BN_CTX_free", error);
    }
};

class Big
{
public:
    Big(const BnApi &api, BIGNUM *value)
        : api_(api), value_(value)
    {
    }

    Big(Big &&other)
        : api_(other.api_), value_(other.value_)
    {
        other.value_ = nullptr;
    }

    ~Big()
    {
        if (value_) {
            api_.BN_free(value_);
        }
    }

    BIGNUM *get() const { return value_; }
    bool valid() const { return value_ != nullptr; }

    BIGNUM *release()
    {
        BIGNUM *value = value_;
        value_ = nullptr;
        return value;
    }

    void reset(BIGNUM *value)
    {
        if (value_) {
            api_.BN_free(value_);
        }
        value_ = value;
    }

private:
    const BnApi &api_;
    BIGNUM *value_;
    Big(const Big &);
    Big &operator=(const Big &);
    Big &operator=(Big &&);
};

class BnCtx
{
public:
    explicit BnCtx(const BnApi &api)
        : api_(api), ctx_(api.BN_CTX_new())
    {
    }
    ~BnCtx()
    {
        if (ctx_) {
            api_.BN_CTX_free(ctx_);
        }
    }
    BN_CTX *get() const { return ctx_; }
    bool valid() const { return ctx_ != nullptr; }

private:
    const BnApi &api_;
    BN_CTX *ctx_;
    BnCtx(const BnCtx &);
    BnCtx &operator=(const BnCtx &);
};

Big bigFromBytes(const BnApi &api, const QByteArray &data)
{
    return Big(api, api.BN_bin2bn(
            reinterpret_cast<const unsigned char *>(data.constData()),
            data.size(), nullptr));
}

Big bigFromWord(const BnApi &api, unsigned long word)
{
    Big result(api, api.BN_new());
    if (result.valid()) {
        api.BN_set_word(result.get(), word);
    }
    return result;
}

bool bigToFixedBytes(const BnApi &api, const BIGNUM *value, int length,
                     QByteArray *out, QString *error)
{
    const int bits = api.BN_num_bits(value);
    const int needed = (bits + 7) / 8;
    if (needed > length) {
        setError(error, QStringLiteral("bignum is %1 bytes, expected at most %2")
                 .arg(needed).arg(length));
        return false;
    }
    QByteArray buffer(length, '\0');
    if (needed > 0) {
        const int written = api.BN_bn2bin(
                value, reinterpret_cast<unsigned char *>(buffer.data()) +
                (length - needed));
        if (written != needed) {
            setError(error, QStringLiteral("BN_bn2bin returned %1, expected %2")
                     .arg(written).arg(needed));
            return false;
        }
    }
    *out = buffer;
    return true;
}

bool isPrimeCandidate(const BnApi &api, BN_CTX *ctx, const BIGNUM *candidate,
                      bool *prime, QString *error)
{
    const int result = api.BN_is_prime_ex(candidate, 20, ctx, nullptr);
    if (result < 0) {
        setError(error, QStringLiteral("OpenSSL primality test failed"));
        return false;
    }
    if (result != 1) {
        *prime = false;
        return true;
    }
    const unsigned long mod = api.BN_mod_word(candidate, kRsaExponent);
    if (mod == static_cast<unsigned long>(-1)) {
        setError(error, QStringLiteral("OpenSSL BN_mod_word failed"));
        return false;
    }
    *prime = (mod != 1UL);
    return true;
}

bool findPrimeFrom(const BnApi &api, BN_CTX *ctx,
                   const Big &start, const Big *upper,
                   Big *out, QString *error)
{
    Big candidate(api, api.BN_dup(start.get()));
    if (!candidate.valid()) {
        setError(error, QStringLiteral("BN_dup failed"));
        return false;
    }
    if ((api.BN_mod_word(candidate.get(), 2UL) & 1UL) == 0UL) {
        api.BN_add_word(candidate.get(), 1UL);
    }
    const int max_iterations = 200000;
    for (int i = 0; i < max_iterations; ++i) {
        if (upper && api.BN_cmp(candidate.get(), upper->get()) > 0) {
            setError(error, QStringLiteral("no prime found below interval upper bound"));
            return false;
        }
        bool prime = false;
        if (!isPrimeCandidate(api, ctx, candidate.get(), &prime, error)) {
            return false;
        }
        if (prime) {
            out->reset(api.BN_dup(candidate.get()));
            if (!out->valid()) {
                setError(error, QStringLiteral("BN_dup failed for prime"));
                return false;
            }
            return true;
        }
        api.BN_add_word(candidate.get(), 2UL);
    }
    setError(error, QStringLiteral("prime search exceeded %1 candidates").arg(max_iterations));
    return false;
}

bool integerSqrt(const BnApi &api, BN_CTX *ctx, const BIGNUM *value,
                 Big *out, QString *error)
{
    const int bits = api.BN_num_bits(value);
    Big one = bigFromWord(api, 1);
    Big x(api, api.BN_new());
    if (!one.valid() || !x.valid() ||
            !api.BN_lshift(x.get(), one.get(), (bits + 1) / 2)) {
        setError(error, QStringLiteral("integer sqrt init failed"));
        return false;
    }
    for (int i = 0; i < 200; ++i) {
        Big quotient(api, api.BN_new());
        Big remainder(api, api.BN_new());
        Big sum(api, api.BN_new());
        Big y(api, api.BN_new());
        if (!quotient.valid() || !remainder.valid() || !sum.valid() || !y.valid() ||
                !api.BN_div(quotient.get(), remainder.get(), value, x.get(), ctx) ||
                !api.BN_add(sum.get(), x.get(), quotient.get()) ||
                !api.BN_rshift1(y.get(), sum.get())) {
            setError(error, QStringLiteral("integer sqrt iteration failed"));
            return false;
        }
        if (api.BN_cmp(y.get(), x.get()) >= 0) {
            break;
        }
        if (!api.BN_copy(x.get(), y.get())) {
            setError(error, QStringLiteral("BN_copy failed"));
            return false;
        }
    }
    Big square(api, api.BN_new());
    if (!square.valid()) {
        setError(error, QStringLiteral("BN_new failed"));
        return false;
    }
    for (int i = 0; i < 16; ++i) {
        if (!api.BN_mul(square.get(), x.get(), x.get(), ctx)) {
            setError(error, QStringLiteral("BN_mul failed"));
            return false;
        }
        if (api.BN_cmp(square.get(), value) <= 0) {
            out->reset(api.BN_dup(x.get()));
            if (!out->valid()) {
                setError(error, QStringLiteral("BN_dup failed"));
                return false;
            }
            return true;
        }
        api.BN_sub_word(x.get(), 1UL);
    }
    setError(error, QStringLiteral("integer sqrt adjustment failed"));
    return false;
}

QByteArray mgf1Sha256(const QByteArray &seed, int length)
{
    QByteArray out;
    quint32 counter = 0;
    while (out.size() < length) {
        QByteArray encoded(4, '\0');
        encoded[0] = static_cast<char>((counter >> 24) & 0xFF);
        encoded[1] = static_cast<char>((counter >> 16) & 0xFF);
        encoded[2] = static_cast<char>((counter >> 8) & 0xFF);
        encoded[3] = static_cast<char>(counter & 0xFF);
        out.append(sha256(seed + encoded));
        ++counter;
    }
    return out.left(length);
}

bool pssSign(const BnApi &api, BN_CTX *ctx, const QByteArray &message,
             const BIGNUM *modulus, const BIGNUM *private_exponent,
             const QByteArray &salt, QByteArray *signature, QString *error)
{
    const int emBits = api.BN_num_bits(modulus) - 1;
    const int emLen = (emBits + 7) / 8;
    const int hLen = 32;
    const int sLen = salt.size();
    if (sLen != hLen || emLen != 256) {
        setError(error, QStringLiteral("unexpected PSS parameters emLen=%1 salt=%2")
                 .arg(emLen).arg(sLen));
        return false;
    }
    const QByteArray mHash = sha256(message);
    const QByteArray separator(8, '\0');
    const QByteArray h = sha256(separator + mHash + salt);
    const int dbLen = emLen - hLen - 1;
    QByteArray db(dbLen, '\0');
    db[dbLen - sLen - 1] = static_cast<char>(0x01);
    for (int i = 0; i < sLen; ++i) {
        db[dbLen - sLen + i] = salt.at(i);
    }
    const QByteArray dbMask = mgf1Sha256(h, dbLen);
    QByteArray masked(dbLen, '\0');
    for (int i = 0; i < dbLen; ++i) {
        masked[i] = static_cast<char>(static_cast<quint8>(db.at(i)) ^
                                      static_cast<quint8>(dbMask.at(i)));
    }
    const int clearBits = 8 * emLen - emBits;
    masked[0] = static_cast<char>(static_cast<quint8>(masked.at(0)) & (0xFF >> clearBits));
    QByteArray em = masked + h;
    em.append(static_cast<char>(0xBC));

    Big base = bigFromBytes(api, em);
    Big result(api, api.BN_new());
    if (!base.valid() || !result.valid() ||
            !api.BN_mod_exp(result.get(), base.get(), private_exponent, modulus, ctx)) {
        setError(error, QStringLiteral("PSS RSA private operation failed"));
        return false;
    }
    if (!bigToFixedBytes(api, result.get(), 256, signature, error)) {
        return false;
    }
    return true;
}

bool pssVerify(const BnApi &api, BN_CTX *ctx, const QByteArray &message,
               const QByteArray &signature, const BIGNUM *modulus, QString *error)
{
    const int emBits = api.BN_num_bits(modulus) - 1;
    const int emLen = (emBits + 7) / 8;
    const int hLen = 32;
    const int sLen = 32;
    if (emLen != 256 || signature.size() != 256) {
        setError(error, QStringLiteral("unexpected PSS verify sizes"));
        return false;
    }
    Big sig = bigFromBytes(api, signature);
    Big exponent = bigFromWord(api, kRsaExponent);
    Big recovered(api, api.BN_new());
    if (!sig.valid() || !exponent.valid() || !recovered.valid() ||
            !api.BN_mod_exp(recovered.get(), sig.get(), exponent.get(), modulus, ctx)) {
        setError(error, QStringLiteral("PSS verify RSA public operation failed"));
        return false;
    }
    QByteArray em;
    if (!bigToFixedBytes(api, recovered.get(), emLen, &em, error)) {
        return false;
    }
    if (static_cast<quint8>(em.at(emLen - 1)) != 0xBC) {
        setError(error, QStringLiteral("PSS verify trailer mismatch"));
        return false;
    }
    const int dbLen = emLen - hLen - 1;
    const QByteArray masked = em.left(dbLen);
    const QByteArray h = em.mid(dbLen, hLen);
    const QByteArray dbMask = mgf1Sha256(h, dbLen);
    QByteArray db(dbLen, '\0');
    for (int i = 0; i < dbLen; ++i) {
        db[i] = static_cast<char>(static_cast<quint8>(masked.at(i)) ^
                                  static_cast<quint8>(dbMask.at(i)));
    }
    const int clearBits = 8 * emLen - emBits;
    db[0] = static_cast<char>(static_cast<quint8>(db.at(0)) & (0xFF >> clearBits));
    for (int i = 0; i < dbLen - sLen - 1; ++i) {
        if (db.at(i) != '\0') {
            setError(error, QStringLiteral("PSS verify padding mismatch"));
            return false;
        }
    }
    if (static_cast<quint8>(db.at(dbLen - sLen - 1)) != 0x01) {
        setError(error, QStringLiteral("PSS verify separator mismatch"));
        return false;
    }
    const QByteArray salt = db.right(sLen);
    const QByteArray expectedH = sha256(QByteArray(8, '\0') + sha256(message) + salt);
    if (expectedH != h) {
        setError(error, QStringLiteral("PSS verify hash mismatch"));
        return false;
    }
    return true;
}

bool generateConstrainedKey(const BnApi &api, BN_CTX *ctx,
                            int fixed_off, const QByteArray &fixed_bytes,
                            Big *modulus_out, Big *private_out,
                            QByteArray *modulus_bytes_out, QString *error)
{
    const int fixed_len = fixed_bytes.size();
    const int low_len = 256 - fixed_off - fixed_len;
    if (low_len <= 0) {
        setError(error, QStringLiteral("invalid constrained modulus region"));
        return false;
    }

    QByteArray high = randomBytes(fixed_off);
    if (fixed_off > 0) {
        high[0] = static_cast<char>(static_cast<quint8>(high.at(0)) | 0x80);
    }
    const QByteArray n0_bytes = high + fixed_bytes + QByteArray(low_len, '\0');
    Big n0 = bigFromBytes(api, n0_bytes);
    if (!n0.valid() || api.BN_num_bits(n0.get()) != 2048) {
        setError(error, QStringLiteral("constrained modulus template is not 2048-bit"));
        return false;
    }

    Big one = bigFromWord(api, 1);
    Big n1(api, api.BN_dup(n0.get()));
    Big lift(api, api.BN_new());
    if (!one.valid() || !n1.valid() || !lift.valid() ||
            !api.BN_lshift(lift.get(), one.get(), low_len * 8) ||
            !api.BN_add(n1.get(), n0.get(), lift.get())) {
        setError(error, QStringLiteral("constrained modulus interval setup failed"));
        return false;
    }
    Big n1_minus_one(api, api.BN_dup(n1.get()));
    if (!n1_minus_one.valid()) {
        setError(error, QStringLiteral("BN_dup failed"));
        return false;
    }
    api.BN_sub_word(n1_minus_one.get(), 1UL);

    Big sqrt_n(api, api.BN_new());
    if (!sqrt_n.valid() || !integerSqrt(api, ctx, n0.get(), &sqrt_n, error)) {
        return false;
    }
    const QByteArray p_offset = randomBytes(8);
    Big p_offset_bn = bigFromBytes(api, p_offset);
    Big p_start(api, api.BN_new());
    if (!p_offset_bn.valid() || !p_start.valid() ||
            !api.BN_add(p_start.get(), sqrt_n.get(), p_offset_bn.get())) {
        setError(error, QStringLiteral("prime p start setup failed"));
        return false;
    }
    Big p(api, api.BN_new());
    if (!p.valid() || !findPrimeFrom(api, ctx, p_start, nullptr, &p, error)) {
        return false;
    }
    if (api.BN_num_bits(p.get()) != 1024) {
        setError(error, QStringLiteral("prime p is not 1024-bit"));
        return false;
    }

    Big q_lo(api, api.BN_new());
    Big remainder(api, api.BN_new());
    Big q_hi(api, api.BN_new());
    if (!q_lo.valid() || !remainder.valid() || !q_hi.valid() ||
            !api.BN_div(q_lo.get(), remainder.get(), n0.get(), p.get(), ctx)) {
        setError(error, QStringLiteral("q_lo division failed"));
        return false;
    }
    if (api.BN_num_bits(remainder.get()) != 0) {
        // ceil(N0 / p)
        if (!api.BN_add_word(q_lo.get(), 1UL)) {
            setError(error, QStringLiteral("q_lo ceil adjustment failed"));
            return false;
        }
    }
    if (!api.BN_div(q_hi.get(), remainder.get(), n1_minus_one.get(), p.get(), ctx)) {
        setError(error, QStringLiteral("q_hi division failed"));
        return false;
    }

    Big pow1023(api, api.BN_new());
    Big max1024(api, api.BN_new());
    if (!pow1023.valid() || !max1024.valid() ||
            !api.BN_lshift(pow1023.get(), one.get(), 1023) ||
            !api.BN_lshift(max1024.get(), one.get(), 1024)) {
        setError(error, QStringLiteral("q bounds setup failed"));
        return false;
    }
    api.BN_sub_word(max1024.get(), 1UL);

    Big lo(api, api.BN_new());
    Big hi(api, api.BN_new());
    if (!lo.valid() || !hi.valid()) {
        setError(error, QStringLiteral("q bounds alloc failed"));
        return false;
    }
    api.BN_copy(lo.get(), api.BN_cmp(q_lo.get(), pow1023.get()) < 0
                ? pow1023.get() : q_lo.get());
    api.BN_copy(hi.get(), api.BN_cmp(q_hi.get(), max1024.get()) > 0
                ? max1024.get() : q_hi.get());
    if (api.BN_cmp(lo.get(), hi.get()) > 0) {
        setError(error, QStringLiteral("constrained q interval is empty"));
        return false;
    }

    const QByteArray q_offset = randomBytes(16);
    Big q_offset_bn = bigFromBytes(api, q_offset);
    Big q_start(api, api.BN_new());
    if (!q_offset_bn.valid() || !q_start.valid() ||
            !api.BN_add(q_start.get(), lo.get(), q_offset_bn.get())) {
        setError(error, QStringLiteral("q start setup failed"));
        return false;
    }
    if (api.BN_cmp(q_start.get(), hi.get()) > 0) {
        api.BN_copy(q_start.get(), lo.get());
    }
    Big q(api, api.BN_new());
    if (!q.valid()) {
        setError(error, QStringLiteral("q alloc failed"));
        return false;
    }
    QString first_error;
    if (!findPrimeFrom(api, ctx, q_start, &hi, &q, &first_error)) {
        q.reset(api.BN_new());
        if (!q.valid()) {
            setError(error, QStringLiteral("q alloc failed"));
            return false;
        }
        api.BN_copy(q_start.get(), lo.get());
        if (!findPrimeFrom(api, ctx, q_start, &hi, &q, error)) {
            return false;
        }
    }
    if (api.BN_cmp(p.get(), q.get()) == 0) {
        setError(error, QStringLiteral("generated p and q are equal"));
        return false;
    }

    Big modulus(api, api.BN_new());
    if (!modulus.valid() || !api.BN_mul(modulus.get(), p.get(), q.get(), ctx) ||
            api.BN_num_bits(modulus.get()) != 2048) {
        setError(error, QStringLiteral("constrained modulus multiplication failed"));
        return false;
    }
    QByteArray modulus_bytes;
    if (!bigToFixedBytes(api, modulus.get(), 256, &modulus_bytes, error)) {
        return false;
    }
    if (modulus_bytes.mid(fixed_off, fixed_len) != fixed_bytes) {
        setError(error, QStringLiteral("generated modulus does not preserve fixed bytes"));
        return false;
    }

    Big p1(api, api.BN_dup(p.get()));
    Big q1(api, api.BN_dup(q.get()));
    Big gcd(api, api.BN_new());
    Big product(api, api.BN_new());
    Big lcm(api, api.BN_new());
    Big rem(api, api.BN_new());
    Big exponent = bigFromWord(api, kRsaExponent);
    Big private_exp(api, api.BN_new());
    if (!p1.valid() || !q1.valid() || !gcd.valid() || !product.valid() ||
            !lcm.valid() || !rem.valid() || !exponent.valid() || !private_exp.valid()) {
        setError(error, QStringLiteral("RSA private exponent setup failed"));
        return false;
    }
    api.BN_sub_word(p1.get(), 1UL);
    api.BN_sub_word(q1.get(), 1UL);
    if (!api.BN_gcd(gcd.get(), p1.get(), q1.get(), ctx) ||
            !api.BN_mul(product.get(), p1.get(), q1.get(), ctx) ||
            !api.BN_div(lcm.get(), rem.get(), product.get(), gcd.get(), ctx)) {
        setError(error, QStringLiteral("RSA lcm computation failed"));
        return false;
    }
    if (!api.BN_mod_inverse(private_exp.get(), exponent.get(), lcm.get(), ctx)) {
        setError(error, QStringLiteral("RSA private exponent is not invertible"));
        return false;
    }

    modulus_out->reset(modulus.release());
    private_out->reset(private_exp.release());
    *modulus_bytes_out = modulus_bytes;
    return true;
}

} // namespace

BootromScanResult SocIdTargetMinter::scanBootrom(const QByteArray &bootrom)
{
    BootromScanResult scan;
    scan.mmm_magic = containsBytes(bootrom, "MMM", 3);
    static const char sel5_sub5[] = {
        static_cast<char>(0xA0), static_cast<char>(0xF5), static_cast<char>(0xA0),
        static_cast<char>(0x61), 0x2C, 0x39
    };
    scan.sel5_parser_sub5 = containsBytes(bootrom, sel5_sub5, sizeof(sel5_sub5));
    scan.sel5_parser_sub7 = containsParserSub7(bootrom);
    scan.sel5_verifier_sub7 = containsVerifierSub7(bootrom);
    static const char bit7_keyrec[] = {
        static_cast<char>(0x47), static_cast<char>(0xF2), 0x6F, 0x04
    };
    static const char gate_707b[] = {
        static_cast<char>(0x47), static_cast<char>(0xF2), 0x7B, 0x04
    };
    static const char sentinel_a[] = {
        0x66, 0x55, 0x66, 0x55
    };
    static const char sentinel_b[] = {
        0x55, 0x66, 0x55, 0x66
    };
    scan.block4_bit7_rom_keyrec = containsBytes(bootrom, bit7_keyrec, sizeof(bit7_keyrec));
    scan.fuse_gate_707b = containsBytes(bootrom, gate_707b, sizeof(gate_707b));
    scan.sentinel_both = containsBytes(bootrom, sentinel_a, sizeof(sentinel_a)) &&
            containsBytes(bootrom, sentinel_b, sizeof(sentinel_b));
    scan.candidate_selector5_sub7 = scan.mmm_magic && scan.sel5_parser_sub7 &&
            scan.sel5_verifier_sub7 && scan.block4_bit7_rom_keyrec;
    findKeyTable(bootrom, &scan.key_table_base, &scan.key_slots);
    return scan;
}

bool SocIdTargetMinter::validateRomSlot(const QByteArray &slot, QString *error)
{
    if (slot.size() != kRomSlotSize) {
        setError(error, QStringLiteral("ROM key slot is %1 bytes, expected 0x20c")
                 .arg(slot.size()));
        return false;
    }
    if (readLe32(slot, 0) != 2 || readLe32(slot, 4) != 0x80) {
        setError(error, QStringLiteral("unexpected ROM slot header type=%1 len=%2")
                 .arg(readLe32(slot, 0)).arg(readLe32(slot, 4)));
        return false;
    }
    if (static_cast<quint8>(slot.at(0xC)) != 1 ||
            static_cast<quint8>(slot.at(0xD)) != 0 ||
            static_cast<quint8>(slot.at(0xE)) != 1 ||
            static_cast<quint8>(slot.at(0xF)) != 0) {
        setError(error, QStringLiteral("unexpected ROM slot exponent bytes"));
        return false;
    }
    return true;
}

QByteArray SocIdTargetMinter::swapRomModulus(const QByteArray &slot)
{
    if (slot.size() != kRomSlotSize) {
        return QByteArray();
    }
    QByteArray swapped(0x100, '\0');
    for (int i = 0; i < 0x100; i += 2) {
        swapped[i] = slot.at(0x10C + i + 1);
        swapped[i + 1] = slot.at(0x10C + i);
    }
    return swapped;
}

bool SocIdTargetMinter::templateEmbedsRomSlot(const QByteArray &template_blob,
                                              const QByteArray &target_slot)
{
    if (template_blob.size() != kPackageSize || target_slot.size() != kRomSlotSize) {
        return false;
    }
    if (!validateRomSlot(target_slot)) {
        return false;
    }
    const quint32 slot_type = readLe32(target_slot, 0);
    const quint32 slot_len = readLe32(target_slot, 4);
    if (template_blob.mid(0x1C4, 8) !=
            readLe32Bytes(slot_type * 2) + readLe32Bytes(slot_len * 2)) {
        return false;
    }
    if (template_blob.mid(0x1D0, 4) != QByteArray::fromHex("00010001")) {
        return false;
    }
    return template_blob.mid(0x2D0, 0x100) == swapRomModulus(target_slot);
}

bool SocIdTargetMinter::mintPackage(const QByteArray &template_blob,
                                    const QByteArray &target_slot,
                                    const QByteArray &soc_id,
                                    QByteArray *out_package,
                                    QString *error)
{
    if (template_blob.size() != kPackageSize) {
        setError(error, QStringLiteral("template size is %1, expected 0xB00")
                 .arg(template_blob.size()));
        return false;
    }
    if (soc_id.size() != kTokenLength) {
        setError(error, QStringLiteral("SoC ID is %1 bytes, expected 32")
                 .arg(soc_id.size()));
        return false;
    }
    if (!validateRomSlot(target_slot, error)) {
        return false;
    }
    const quint32 slot_type = readLe32(target_slot, 0);
    const quint32 slot_len = readLe32(target_slot, 4);

    QByteArray b = template_blob;
    if (b.mid(0x1B4, 4) != QByteArray::fromHex("58f391e2")) {
        setError(error, QStringLiteral("missing 0x1b4 type-1 TLV magic"));
        return false;
    }
    if (readLe16(b, 0x1BC) != 0x52C ||
            ((readLe32(b, 0x1C0) >> 16) & 0xF) != 1) {
        setError(error, QStringLiteral("unexpected 0x1b4 TLV size/type"));
        return false;
    }
    if (b.mid(0x1C4, 8) != readLe32Bytes(slot_type * 2) + readLe32Bytes(slot_len * 2)) {
        setError(error, QStringLiteral("unexpected overlapping fake keyrec header"));
        return false;
    }
    if (b.mid(0x1D0, 4) != QByteArray::fromHex("00010001")) {
        setError(error, QStringLiteral("unexpected overlapping fake keyrec exponent"));
        return false;
    }
    if (b.mid(0x6E0, 4) != QByteArray::fromHex("58f391e2") ||
            readLe16(b, 0x6E8) != 0x350 ||
            ((readLe32(b, 0x6EC) >> 16) & 0xF) != 3) {
        setError(error, QStringLiteral("unexpected 0x6e0 type-3 TLV header"));
        return false;
    }

    const QByteArray swapped = swapRomModulus(target_slot);
    b.replace(0x2D0, 0xC8, swapped.left(0xC8));

    const QByteArray k1_fixed = b.mid(0x1B4, 0x20);
    const QByteArray k2_fixed = swapped.mid(0xC8, 0x38);
    const QByteArray k3_fixed = b.mid(0x6E0, 0x10);

    BnApi api;
    if (!api.load(error)) {
        return false;
    }
    BnCtx ctx(api);
    if (!ctx.valid()) {
        setError(error, QStringLiteral("BN_CTX_new failed"));
        return false;
    }

    Big n1(api, api.BN_new());
    Big d1(api, api.BN_new());
    Big n2(api, api.BN_new());
    Big d2(api, api.BN_new());
    Big n3(api, api.BN_new());
    Big d3(api, api.BN_new());
    QByteArray mod1, mod2, mod3;
    if (!n1.valid() || !d1.valid() || !n2.valid() || !d2.valid() ||
            !n3.valid() || !d3.valid()) {
        setError(error, QStringLiteral("RSA modulus allocation failed"));
        return false;
    }
    if (!generateConstrainedKey(api, ctx.get(), 0x28, k1_fixed,
                                &n1, &d1, &mod1, error) ||
            !generateConstrainedKey(api, ctx.get(), 0x00, k2_fixed,
                                    &n2, &d2, &mod2, error) ||
            !generateConstrainedKey(api, ctx.get(), 0x28, k3_fixed,
                                    &n3, &d3, &mod3, error)) {
        return false;
    }

    b.replace(0x18C, 0x100, mod1);
    b.replace(0x398, 0x100, mod2);
    b.replace(0x6B8, 0x100, mod3);
    b.replace(kTokenOffset, kTokenLength, soc_id);

    const QByteArray body = b;
    QByteArray sig1, sig2, sig3;
    if (!pssSign(api, ctx.get(), body.mid(0x70, 0x42C), n1.get(), d1.get(),
                 randomBytes(32), &sig1, error) ||
            !pssSign(api, ctx.get(), body.mid(0x59C, 0x250), n2.get(), d2.get(),
                     randomBytes(32), &sig2, error) ||
            !pssSign(api, ctx.get(), body.mid(0x8EC, 0x44), n3.get(), d3.get(),
                     randomBytes(32), &sig3, error)) {
        return false;
    }
    b.replace(0x49C, 0x100, sig1);
    b.replace(0x7EC, 0x100, sig2);
    b.replace(0x930, 0x100, sig3);

    if (b.mid(kTokenOffset, kTokenLength) != soc_id) {
        setError(error, QStringLiteral("minted package token mismatch"));
        return false;
    }
    if (b.mid(0x7CC, 0x20) != sha256(b.left(0x6C))) {
        setError(error, QStringLiteral("minted package main hash pin mismatch"));
        return false;
    }
    if (!pssVerify(api, ctx.get(), b.mid(0x70, 0x42C), b.mid(0x49C, 0x100),
                   n1.get(), error) ||
            !pssVerify(api, ctx.get(), b.mid(0x59C, 0x250), b.mid(0x7EC, 0x100),
                       n2.get(), error) ||
            !pssVerify(api, ctx.get(), b.mid(0x8EC, 0x44), b.mid(0x930, 0x100),
                       n3.get(), error)) {
        return false;
    }
    *out_package = b;
    return true;
}

QByteArray SocIdTargetMinter::knownCandidateSlotA0()
{
    static const char *kSlotHex =
            "0200000080000000fda27f0001000100e20523a0cab1913eefca39165ac90824"
            "1577a03e51064fb19dc35b9fe7c61727f45c022f504491a896bc1639b5c20df1"
            "4f607e361b5f9fe69ad5c0ca3fb61a8473251f37e82305fa2b6ab4f9e92d38c5"
            "513d9b9d43d4217223db684df73d8d6ebb3e8a42dac6c93e4ca27d13d10f2b63"
            "048868bfc3d6f7fb47795b3638ce8d029748e53ec29debbd5fdd93fd9e091c3f"
            "789e1f38edf7b5e6b7655c9d9bd97c48c4ec518ee2cfb9dbd03b2251806883b3"
            "d85573e21d16258689377184e84385112135a16499f9a211603b0ae48791b2ff"
            "805270b78f479078cde89ec680ddc34e6fdaeb7e76767345b22d678cce6cbe2e"
            "f4a95599bc05697130480ea22fc06dcf8d682eb3467477777fecdb704fc4de81"
            "c79fe9ce79914890b871538100b39288e50b3c6112a3fa9a65a23622128644e9"
            "8572388a8726171ee37456d9b484698152233cd1dcbad0e38f52edc5497dda9c"
            "9e5d66b8e7b6f8ee39209f79401d0a9ffe94de60beec9ec33fe64998038ecf39"
            "375c7a48fcf8d7c4c0698905642c10d2147ea34d3fcac7db438b3fbc6f8e3ef8"
            "4e69dc247322d5449e9c3e52c6392eeafab56b2cfb0624e938202674851bb740"
            "cbc1d69be7a0601c377f6150f20ec3b63a17bd97a992455130035df52818c7e8"
            "a05cc49eb25007523fa178162509ca5b173acbf03f92b2cba12406e31a0670b8"
            "a30f4931726a06bd9a56abf5";
    return QByteArray::fromHex(kSlotHex);
}

bool SocIdTargetMinter::isKnownSupportedHwcode(quint16 hwcode,
                                               QString *name,
                                               bool *live_verified)
{
    static const SupportedTarget kTargets[] = {
        {0x1208, "MT6789/MT8781V", true},
        {0x0996, "MT6853", false},
        {0x1129, "MT6855", false},
        {0x0959, "MT6877", false},
        {0x0950, "MT6893", false},
        {0x1172, "MT6895", false},
    };
    for (const SupportedTarget &target : kTargets) {
        if (target.hwcode == hwcode) {
            if (name) {
                *name = QString::fromLatin1(target.name);
            }
            if (live_verified) {
                *live_verified = target.live_verified;
            }
            return true;
        }
    }
    if (name) {
        name->clear();
    }
    if (live_verified) {
        *live_verified = false;
    }
    return false;
}

QString SocIdTargetMinter::describeUnsupportedHwcode(quint16 hwcode)
{
    return QStringLiteral(
            "SPFlash cannot mint a target-specific cert package for this device "
            "(hwcode=0x%1): hwcode is not in the known selector-5 subtype-7 candidate "
            "table and BROM 0xD1 reads of BootROM memory are denied pre-SLA (status 0x1d08), "
            "so live BootROM parser/layout/key material cannot be read. No 0xE0 was sent. "
            "Supply a cert manually in Security Mode > Certification File.")
            .arg(hwcode, 4, 16, QLatin1Char('0'));
}

QString SocIdTargetMinter::describeUnsupportedBootrom(const BootromScanResult &scan,
                                                      quint16 hwcode)
{
    QStringList missing;
    if (!scan.mmm_magic) {
        missing << QStringLiteral("MMM parser magic");
    }
    if (!scan.sel5_parser_sub7) {
        missing << QStringLiteral("selector-5 subtype-7 parser");
    }
    if (!scan.sel5_verifier_sub7) {
        missing << QStringLiteral("selector-5 subtype-7 verifier dispatch");
    }
    if (!scan.block4_bit7_rom_keyrec) {
        missing << QStringLiteral("block4 bit7 ROM-keyrec branch");
    }
    if (!scan.fuse_gate_707b) {
        missing << QStringLiteral("0x707b fuse gate");
    }
    if (scan.key_table_base < 0) {
        missing << QStringLiteral("0x20c-stride ROM key table");
    }
    return QStringLiteral(
            "SPFlash cannot mint a target-specific cert package for this device "
            "(hwcode=0x%1): target BootROM lacks %2. No 0xE0 was sent. Supply a cert "
            "manually in Security Mode > Certification File.")
            .arg(hwcode, 4, 16, QLatin1Char('0'))
            .arg(missing.isEmpty() ? QStringLiteral("required selector-5 subtype-7 layout")
                                   : missing.join(QStringLiteral(", ")));
}
