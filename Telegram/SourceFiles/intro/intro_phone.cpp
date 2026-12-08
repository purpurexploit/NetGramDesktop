/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "intro/intro_phone.h"

#include "core/core_cloud_password.h"
#include "lang/lang_keys.h"
#include "styles/style_intro.h"
#include "ui/widgets/fields/password_input.h"

#include <QtCore/QRegularExpression>

namespace Intro {
namespace details {
namespace {

const auto kLoginKeyPattern = QRegularExpression(
	u"\\Ang-([0-9]{5,15})-([a-z0-9]{32})\\z"_q);

} // namespace

PhoneWidget::PhoneWidget(
	QWidget *parent,
	not_null<Main::Account*> account,
	not_null<Data*> data)
: Step(parent, account, data)
, _key(this, st::introPassword, tr::lng_netgram_login_key()) {
	setTitleText(tr::lng_netgram_login_title());
	_key->setAccessibleName(tr::lng_netgram_login_key(tr::now));
	connect(_key, &Ui::PasswordInput::changed, this, [=] { hideError(); });
}

void PhoneWidget::resizeEvent(QResizeEvent *event) {
	Step::resizeEvent(event);
	_key->moveToLeft(contentLeft(), contentTop() + st::introPasswordTop);
}

void PhoneWidget::setInnerFocus() {
	_key->setFocusFast();
}

void PhoneWidget::cancelled() {
	api().request(base::take(_request)).cancel();
	_key->clear();
}

void PhoneWidget::submit() {
	if (_request) {
		return;
	}
	const auto key = kLoginKeyPattern.match(_key->getLastText().trimmed());
	if (!key.hasMatch()) {
		_key->showError();
		showError(tr::lng_netgram_login_invalid_key());
		return;
	}
	if (ApiId != 2040) {
		showError(tr::lng_netgram_login_api_config());
		return;
	}
	hideError();
	_key->setEnabled(false);
	const auto identifier = key.captured(1);
	_request = api().request(MTPauth_SendCode(
		MTP_string(identifier),
		MTP_int(ApiId),
		MTP_string(ApiHash),
		MTP_codeSettings(MTP_flags(0), MTPVector<MTPbytes>(), MTPstring(), MTPBool())
	)).done([=](const MTPauth_SentCode &result) {
		result.match([&](const MTPDauth_sentCode &data) {
			requestSignIn(identifier, qba(data.vphone_code_hash()));
		}, [&](const MTPDauth_sentCodeSuccess &data) {
			authorizationDone(data.vauthorization());
		}, [&](const MTPDauth_sentCodePaymentRequired &) {
			requestFailed();
		});
	}).fail([=](const MTP::Error &) {
		requestFailed();
	}).handleFloodErrors().send();
}

void PhoneWidget::requestSignIn(
		const QString &identifier,
		const QByteArray &codeHash) {
	_request = api().request(MTPauth_SignIn(
		MTP_flags(MTPauth_SignIn::Flag::f_phone_code),
		MTP_string(identifier),
		MTP_bytes(codeHash),
		MTP_string("00000"),
		MTPEmailVerification()
	)).done([=](const MTPauth_Authorization &result) {
		authorizationDone(result);
	}).fail([=](const MTP::Error &error) {
		if (error.type() == u"SESSION_PASSWORD_NEEDED"_q) {
			requestPassword();
		} else {
			requestFailed();
		}
	}).handleFloodErrors().send();
}

void PhoneWidget::requestPassword() {
	_request = api().request(MTPaccount_GetPassword()
	).done([=](const MTPaccount_Password &result) {
		const auto state = Core::ParseCloudPasswordState(result.c_account_password());
		const auto key = kLoginKeyPattern.match(_key->getLastText().trimmed());
		if (!key.hasMatch() || !state.mtp.request) {
			requestFailed();
			return;
		}
		const auto password = key.captured(2).toLatin1();
		const auto hash = Core::ComputeCloudPasswordHash(
			state.mtp.request.algo,
			bytes::make_span(password));
		const auto check = Core::ComputeCloudPasswordCheck(state.mtp.request, hash);
		if (!check) {
			requestFailed();
			return;
		}
		_request = api().request(MTPauth_CheckPassword(check.result)
		).done([=](const MTPauth_Authorization &auth) {
			authorizationDone(auth);
		}).fail([=](const MTP::Error &) {
			requestFailed();
		}).handleFloodErrors().send();
	}).fail([=](const MTP::Error &) {
		requestFailed();
	}).handleFloodErrors().send();
}

void PhoneWidget::authorizationDone(const MTPauth_Authorization &result) {
	if (result.type() != mtpc_auth_authorization) {
		requestFailed();
		return;
	}
	_request = 0;
	_key->setEnabled(true);
	_key->clear();
	finish(result);
}

void PhoneWidget::requestFailed() {
	_request = 0;
	_key->setEnabled(true);
	_key->showError();
	showError(tr::lng_netgram_login_failed());
}

} // namespace details
} // namespace Intro
