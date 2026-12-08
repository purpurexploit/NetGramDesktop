#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QList>
#include <QtCore/QString>
#include <cstdint>

namespace NetGram {

struct KeySyncIdentity {
	QByteArray privateKey;
	QByteArray publicKey;
	~KeySyncIdentity();
};

[[nodiscard]] KeySyncIdentity GenerateKeySyncIdentity();
[[nodiscard]] QString KeySyncVerificationCode(QByteArrayView publicKey);

struct ArchiveRecovery {
	QByteArray token;
	QByteArray password;
	~ArchiveRecovery();
};

[[nodiscard]] ArchiveRecovery PrepareArchiveRecovery(
	QStringView backupCode,
	std::uint64_t userId);

[[nodiscard]] QByteArray OpenArchiveKey(
	QByteArrayView record,
	QByteArrayView slot,
	const ArchiveRecovery &recovery,
	std::uint64_t userId);

[[nodiscard]] QList<QByteArray> OpenKeySyncEnvelope(
	QByteArrayView envelope,
	QByteArrayView devicePrivateKey,
	std::uint64_t userId,
	std::uint64_t requestId);

[[nodiscard]] QString OpenPrivateMessage(QStringView text, QByteArrayView identities);

[[nodiscard]] QByteArray PublicKeyForIdentity(QByteArrayView identity);

[[nodiscard]] QString SealPrivateMessage(
	QStringView text,
	QByteArrayView identities,
	QByteArrayView ownPublicKey,
	QByteArrayView peerPublicKey);

} // namespace NetGram
