/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#pragma once

#include "intro/intro_step.h"

namespace Ui {
class PasswordInput;
} // namespace Ui

namespace Intro {
namespace details {

class PhoneWidget final : public Step {
public:
	PhoneWidget(
		QWidget *parent,
		not_null<Main::Account*> account,
		not_null<Data*> data);

	void setInnerFocus() override;
	void cancelled() override;
	void submit() override;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	void requestSignIn(const QString &identifier, const QByteArray &codeHash);
	void requestPassword();
	void authorizationDone(const MTPauth_Authorization &result);
	void requestFailed();

	object_ptr<Ui::PasswordInput> _key;
	mtpRequestId _request = 0;

};

} // namespace details
} // namespace Intro
