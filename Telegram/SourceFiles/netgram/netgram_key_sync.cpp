#include "netgram/netgram_key_sync.h"

#include <QtCore/QtEndian>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <array>
#include <limits>
#include <memory>

namespace NetGram {
namespace {

constexpr auto kKeySize = 32;
constexpr auto kNonceSize = 12;
constexpr auto kTagSize = 16;
constexpr auto kHeaderSize = 1 + kKeySize + kNonceSize;
constexpr auto kSalt = QByteArrayView("netgram-e2e-v1");

struct Secret {
	std::array<unsigned char, kKeySize> bytes = {};

	~Secret() {
		OPENSSL_cleanse(bytes.data(), bytes.size());
	}
};


bool DeriveKey(QByteArrayView secret, QByteArrayView info, Secret &output) {
	const auto kdf = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>(
		EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
	auto size = output.bytes.size();
	return kdf
		&& EVP_PKEY_derive_init(kdf.get()) == 1
		&& EVP_PKEY_CTX_set_hkdf_md(kdf.get(), EVP_sha256()) == 1
		&& EVP_PKEY_CTX_set1_hkdf_salt(
			kdf.get(),
			reinterpret_cast<const unsigned char*>(kSalt.data()),
			int(kSalt.size())) == 1
		&& EVP_PKEY_CTX_set1_hkdf_key(
			kdf.get(),
			reinterpret_cast<const unsigned char*>(secret.data()),
			int(secret.size())) == 1
		&& EVP_PKEY_CTX_add1_hkdf_info(
			kdf.get(),
			reinterpret_cast<const unsigned char*>(info.data()),
			int(info.size())) == 1
		&& EVP_PKEY_derive(kdf.get(), output.bytes.data(), &size) == 1
		&& size == output.bytes.size();
}


using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

Key LoadPrivateKey(QByteArrayView bytes) {
	return Key(EVP_PKEY_new_raw_private_key(
		EVP_PKEY_X25519, nullptr,
		reinterpret_cast<const unsigned char*>(bytes.data()),
		bytes.size()), EVP_PKEY_free);
}

QByteArray ReadPublicKey(EVP_PKEY *identity) {
	if (!identity) {
		return {};
	}
	auto result = QByteArray(kKeySize, Qt::Uninitialized);
	auto size = size_t(kKeySize);
	return EVP_PKEY_get_raw_public_key(
		identity, reinterpret_cast<unsigned char*>(result.data()), &size) == 1
		&& size == kKeySize
		? result
		: QByteArray();
}

bool DeriveEnvelopeKey(
		EVP_PKEY *identity,
		QByteArrayView peerKey,
		QByteArrayView info,
		Secret &key) {
	auto sharedSecret = Secret();
	const auto sender = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(
		EVP_PKEY_new_raw_public_key(
			EVP_PKEY_X25519,
			nullptr,
			reinterpret_cast<const unsigned char*>(peerKey.data()),
			kKeySize),
		EVP_PKEY_free);
	if (!sender) {
		return false;
	}
	const auto exchange = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>(
		EVP_PKEY_CTX_new(identity, nullptr), EVP_PKEY_CTX_free);
	auto sharedSize = sharedSecret.bytes.size();
	if (!exchange
		|| EVP_PKEY_derive_init(exchange.get()) != 1
		|| EVP_PKEY_derive_set_peer(exchange.get(), sender.get()) != 1
		|| EVP_PKEY_derive(exchange.get(), sharedSecret.bytes.data(), &sharedSize) != 1
		|| sharedSize != sharedSecret.bytes.size()) {
		return false;
	}

	return DeriveKey(
		QByteArrayView(
			reinterpret_cast<const char*>(sharedSecret.bytes.data()), kKeySize),
		info,
		key);
}

QByteArray ReadAuthenticatedPayload(
		const Secret &key,
		QByteArrayView nonce,
		QByteArrayView ciphertext,
		QByteArrayView aad) {
	const auto dataSize = ciphertext.size() - kTagSize;
	if (dataSize <= 0 || dataSize > std::numeric_limits<int>::max()) {
		return {};
	}
	const auto cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>(
		EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	const auto wire = reinterpret_cast<const unsigned char*>(ciphertext.data());
	auto tag = ciphertext.last(kTagSize).toByteArray();
	auto plaintext = QByteArray(dataSize + kTagSize, Qt::Uninitialized);
	auto output = reinterpret_cast<unsigned char*>(plaintext.data());
	auto ignored = 0;
	auto written = 0;
	auto finalSize = 0;
	if (cipher
		&& EVP_DecryptInit_ex(
			cipher.get(), EVP_aes_256_gcm(), nullptr, key.bytes.data(), reinterpret_cast<const unsigned char*>(nonce.data())) == 1
		&& EVP_DecryptUpdate(
			cipher.get(), nullptr, &ignored,
			reinterpret_cast<const unsigned char*>(aad.data()), int(aad.size())) == 1
		&& EVP_DecryptUpdate(
			cipher.get(), output, &written, wire, int(dataSize)) == 1
		&& EVP_CIPHER_CTX_ctrl(cipher.get(), EVP_CTRL_GCM_SET_TAG, kTagSize, tag.data()) == 1
		&& EVP_DecryptFinal_ex(cipher.get(), output + written, &finalSize) == 1
		&& written + finalSize == dataSize) {
		plaintext.resize(dataSize);
		return plaintext;
	}
	OPENSSL_cleanse(output, plaintext.size());
	return {};
}

QByteArray ReadAuthenticatedPayload(
		EVP_PKEY *identity,
		QByteArrayView peerKey,
		QByteArrayView nonce,
		QByteArrayView ciphertext,
		QByteArrayView info,
		QByteArrayView aad) {
	auto key = Secret();
	return DeriveEnvelopeKey(identity, peerKey, info, key)
		? ReadAuthenticatedPayload(key, nonce, ciphertext, aad)
		: QByteArray();
}

QString ReadMessageText(QByteArrayView plaintext) {
	if (plaintext.size() < 4 || plaintext.size() % 4) {
		return {};
	}
	const auto first = static_cast<unsigned char>(plaintext[0]);
	const auto prefix = (first == 254) ? 4 : 1;
	auto size = qsizetype(first);
	if (prefix == 4) {
		size = static_cast<unsigned char>(plaintext[1])
			| (static_cast<unsigned char>(plaintext[2]) << 8)
			| (static_cast<unsigned char>(plaintext[3]) << 16);
	}
	const auto padded = (prefix + size + 3) & ~qsizetype(3);
	if (first == 255 || plaintext.size() < padded + 8
		|| qFromLittleEndian<quint32>(plaintext.data() + padded) != 0x1cb5c415U) {
		return {};
	}
	return QString::fromUtf8(plaintext.sliced(prefix, size));
}

} // namespace

KeySyncIdentity::~KeySyncIdentity() {
	if (!privateKey.isEmpty()) {
		OPENSSL_cleanse(privateKey.data(), privateKey.size());
	}
}

KeySyncIdentity GenerateKeySyncIdentity() {
	const auto context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>(
		EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
	auto generated = static_cast<EVP_PKEY*>(nullptr);
	if (!context
		|| EVP_PKEY_keygen_init(context.get()) != 1
		|| EVP_PKEY_keygen(context.get(), &generated) != 1) {
		return {};
	}
	const auto key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(
		generated, EVP_PKEY_free);
	auto secret = Secret();
	auto publicBytes = std::array<unsigned char, kKeySize>();
	auto secretLength = secret.bytes.size();
	auto publicLength = publicBytes.size();
	if (EVP_PKEY_get_raw_private_key(key.get(), secret.bytes.data(), &secretLength) != 1
		|| secretLength != secret.bytes.size()
		|| EVP_PKEY_get_raw_public_key(key.get(), publicBytes.data(), &publicLength) != 1
		|| publicLength != publicBytes.size()) {
		return {};
	}
	return {
		QByteArray(reinterpret_cast<const char*>(secret.bytes.data()), kKeySize),
		QByteArray(reinterpret_cast<const char*>(publicBytes.data()), kKeySize),
	};
}

QString KeySyncVerificationCode(QByteArrayView publicKey) {
	auto key = Secret();
	if (publicKey.size() != kKeySize || !DeriveKey(publicKey, "keysync-code", key)) {
		return {};
	}
	const auto value = qFromLittleEndian<quint32>(key.bytes.data()) % 1000000;
	const auto digits = QString::number(value).rightJustified(6, QChar('0'));
	return digits.left(3) + QChar(' ') + digits.sliced(3);
}

ArchiveRecovery::~ArchiveRecovery() {
	if (!password.isEmpty()) {
		OPENSSL_cleanse(password.data(), password.size());
	}
}

ArchiveRecovery PrepareArchiveRecovery(
		QStringView backupCode,
		std::uint64_t userId) {
	constexpr auto alphabet = QByteArrayView("ABCDEFGHJKLMNPQRSTUVWXYZ23456789");
	auto code = QByteArray();
	for (const auto character : backupCode) {
		const auto letter = character.toUpper().toLatin1();
		if (letter && alphabet.contains(letter)) {
			code.append(letter);
		}
	}
	if (code.isEmpty() || !userId) {
		return {};
	}
	auto input = QByteArray("netgram-backup-code:")
		+ QByteArray::number(qulonglong(userId)) + ':' + code;
	auto token = QByteArray(32, Qt::Uninitialized);
	auto size = 0U;
	const auto hashed = EVP_Digest(input.constData(), input.size(),
		reinterpret_cast<unsigned char*>(token.data()), &size, EVP_sha256(), nullptr);
	OPENSSL_cleanse(input.data(), input.size());
	auto password = QByteArray("netgram-escrow-secret:netgram-escrow-code:") + code;
	OPENSSL_cleanse(code.data(), code.size());
	return {
		(hashed == 1 && size == 32) ? std::move(token) : QByteArray(),
		std::move(password),
	};
}

QByteArray OpenArchiveKey(
		QByteArrayView record,
		QByteArrayView slot,
		const ArchiveRecovery &recovery,
		std::uint64_t userId) {
	if (record.size() != 87 || record[0] != '\1' || record[1] != '\1'
		|| slot.isEmpty() || recovery.token.size() != 32
		|| recovery.password.isEmpty() || !userId) {
		return {};
	}
	auto memory = qFromLittleEndian<quint32>(record.data() + 2);
	auto rounds = qFromLittleEndian<quint32>(record.data() + 6);
	auto lanes = quint32(quint8(record[10]));
	if (memory < 65536 || memory > 1048576 || rounds < 3 || rounds > 16
		|| lanes < 1 || lanes > 8) {
		return {};
	}
	const auto kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>(
		EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
	const auto context = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>(
		kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
	auto password = recovery.password;
	auto salt = record.sliced(11, 16).toByteArray();
	auto threads = quint32(1);
	const auto params = std::array{
		OSSL_PARAM_construct_octet_string("pass", password.data(), password.size()),
		OSSL_PARAM_construct_octet_string("salt", salt.data(), salt.size()),
		OSSL_PARAM_construct_uint32("memcost", &memory),
		OSSL_PARAM_construct_uint32("iter", &rounds),
		OSSL_PARAM_construct_uint32("lanes", &lanes),
		OSSL_PARAM_construct_uint32("threads", &threads),
		OSSL_PARAM_construct_end(),
	};
	auto key = Secret();
	const auto derived = context && EVP_KDF_derive(
		context.get(), key.bytes.data(), key.bytes.size(), params.data()) == 1;
	OPENSSL_cleanse(password.data(), password.size());
	if (!derived) {
		return {};
	}
	auto account = QByteArray(8, Qt::Uninitialized);
	qToLittleEndian(userId, account.data());
	const auto aad = QByteArray("netgram-e2e-escrow-v1")
		+ account + recovery.token + slot.toByteArray();
	return ReadAuthenticatedPayload(key, record.sliced(27, 12), record.sliced(39), aad);
}

QList<QByteArray> OpenKeySyncEnvelope(
		QByteArrayView envelope,
		QByteArrayView devicePrivateKey,
		std::uint64_t userId,
		std::uint64_t requestId) {
	const auto dataSize = envelope.size() - kHeaderSize - kTagSize;
	if (dataSize <= 0
		|| dataSize % kKeySize
		|| dataSize > std::numeric_limits<int>::max()
		|| envelope[0] != '\1'
		|| devicePrivateKey.size() != kKeySize
		|| !userId
		|| !requestId) {
		return {};
	}
	const auto senderPublicKey = envelope.sliced(1, kKeySize);

	const auto identity = LoadPrivateKey(devicePrivateKey);
	const auto recipientPublicKey = ReadPublicKey(identity.get());
	if (recipientPublicKey.isEmpty()) {
		return {};
	}
	auto binding = QByteArray(16, Qt::Uninitialized);
	qToLittleEndian(userId, binding.data());
	qToLittleEndian(requestId, binding.data() + 8);
	const auto info = QByteArray("keysync") + binding;
	const auto aad = QByteArray("ngks1") + binding + recipientPublicKey + senderPublicKey;
	auto plaintext = ReadAuthenticatedPayload(
		identity.get(),
		senderPublicKey,
		envelope.sliced(1 + kKeySize, kNonceSize),
		envelope.sliced(kHeaderSize),
		info,
		aad);
	auto result = QList<QByteArray>();
	result.reserve(plaintext.size() / kKeySize);
	for (auto offset = qsizetype(); offset < plaintext.size(); offset += kKeySize) {
		result.append(QByteArray(plaintext.constData() + offset, kKeySize));
	}
	if (!plaintext.isEmpty()) {
		OPENSSL_cleanse(plaintext.data(), plaintext.size());
	}
	return result;
}

QString OpenPrivateMessage(QStringView text, QByteArrayView identities) {
	constexpr auto kHeader = 1 + 2 * kKeySize + kNonceSize;
	if (!text.startsWith(u"NG1:") || identities.size() % kKeySize) {
		return {};
	}
	const auto encoded = QByteArray::fromBase64Encoding(
		text.sliced(4).toLatin1(),
		QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
	if (!encoded || encoded.decoded.size() < kHeader + kTagSize + 4
		|| encoded.decoded[0] != '\1') {
		return {};
	}
	const auto wire = QByteArrayView(encoded.decoded);
	const auto first = wire.sliced(1, kKeySize);
	const auto second = wire.sliced(1 + kKeySize, kKeySize);
	for (auto offset = qsizetype(); offset < identities.size(); offset += kKeySize) {
		const auto identity = LoadPrivateKey(identities.sliced(offset, kKeySize));
		const auto publicKey = ReadPublicKey(identity.get());
		const auto peerKey = (publicKey == first) ? second
			: (publicKey == second) ? first : QByteArrayView();
		if (peerKey.isEmpty()) {
			continue;
		}
		const auto plaintext = ReadAuthenticatedPayload(
			identity.get(),
			peerKey,
			wire.sliced(1 + 2 * kKeySize, kNonceSize),
			wire.sliced(kHeader),
			"message",
			wire.sliced(1, 2 * kKeySize));
		if (const auto decoded = ReadMessageText(plaintext); !decoded.isNull()) {
			return decoded;
		}
	}
	return {};
}

QByteArray PublicKeyForIdentity(QByteArrayView identity) {
	if (identity.size() != kKeySize) {
		return {};
	}
	return ReadPublicKey(LoadPrivateKey(identity).get());
}

QString SealPrivateMessage(
		QStringView text,
		QByteArrayView identities,
		QByteArrayView ownPublicKey,
		QByteArrayView peerPublicKey) {
	if (ownPublicKey.size() != kKeySize || peerPublicKey.size() != kKeySize
		|| identities.size() % kKeySize || text.isEmpty()) {
		return {};
	}
	auto identity = Key(nullptr, EVP_PKEY_free);
	for (auto offset = qsizetype(); offset < identities.size(); offset += kKeySize) {
		auto candidate = LoadPrivateKey(identities.sliced(offset, kKeySize));
		if (ReadPublicKey(candidate.get()) == ownPublicKey) {
			identity = std::move(candidate);
			break;
		}
	}
	auto key = Secret();
	if (!identity || !DeriveEnvelopeKey(identity.get(), peerPublicKey, "message", key)) {
		return {};
	}
	auto utf8 = text.toUtf8();
	const auto size = utf8.size();
	if (size > 0xffffff) {
		OPENSSL_cleanse(utf8.data(), utf8.size());
		return {};
	}
	auto plaintext = QByteArray();
	if (size < 254) {
		plaintext.append(char(size));
	} else {
		plaintext.append(char(254));
		for (auto shift = 0; shift < 24; shift += 8) {
			plaintext.append(char((size >> shift) & 0xff));
		}
	}
	plaintext.append(utf8);
	OPENSSL_cleanse(utf8.data(), utf8.size());
	plaintext.append((4 - plaintext.size() % 4) % 4, '\0');
	plaintext.append(QByteArray::fromHex("15c4b51c00000000"));

	const auto aad = ownPublicKey.toByteArray() + peerPublicKey;
	auto nonce = std::array<unsigned char, kNonceSize>();
	const auto cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>(
		EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	auto encrypted = QByteArray(plaintext.size() + kTagSize, Qt::Uninitialized);
	auto output = reinterpret_cast<unsigned char*>(encrypted.data());
	auto ignored = 0;
	auto written = 0;
	auto finalSize = 0;
	const auto ok = cipher
		&& RAND_bytes(nonce.data(), kNonceSize) == 1
		&& EVP_EncryptInit_ex(
			cipher.get(), EVP_aes_256_gcm(), nullptr, key.bytes.data(), nonce.data()) == 1
		&& EVP_EncryptUpdate(
			cipher.get(), nullptr, &ignored,
			reinterpret_cast<const unsigned char*>(aad.data()), int(aad.size())) == 1
		&& EVP_EncryptUpdate(
			cipher.get(), output, &written,
			reinterpret_cast<const unsigned char*>(plaintext.data()), int(plaintext.size())) == 1
		&& EVP_EncryptFinal_ex(cipher.get(), output + written, &finalSize) == 1
		&& written + finalSize == plaintext.size()
		&& EVP_CIPHER_CTX_ctrl(
			cipher.get(), EVP_CTRL_GCM_GET_TAG, kTagSize, output + written + finalSize) == 1;
	OPENSSL_cleanse(plaintext.data(), plaintext.size());
	if (!ok) {
		return {};
	}
	const auto wire = QByteArray(1, '\1') + aad
		+ QByteArrayView(reinterpret_cast<const char*>(nonce.data()), kNonceSize)
		+ encrypted;
	return QString::fromLatin1(
		"NG1:" + wire.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

} // namespace NetGram
