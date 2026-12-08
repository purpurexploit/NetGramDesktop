#pragma once

namespace NetGram {

inline bool ReadVectorSize(
		const mtpPrime *&from,
		const mtpPrime *end,
		mtpPrime &size) {
	if (end - from < 2 || *from++ != mtpc_vector) {
		return false;
	}
	size = *from++;
	return size >= 0 && size <= end - from;
}

inline bool ReadLegacyInlineButton(
		const mtpPrime *&from,
		const mtpPrime *end,
		MTPKeyboardInlineButton &result) {
	if (end - from < 2) {
		return false;
	}
	const auto type = uint32(*from++);
	const auto flags = uint32(*from++);
	auto style = MTPKeyboardButtonStyle();
	auto text = MTPstring();
	if (((flags & (1U << 10)) && !style.read(from, end))
		|| !text.read(from, end)) {
		return false;
	}
	auto payload = MTPInlineButtonType();
	switch (type) {
	case 0xd80c25ec:
	case 0xe846b1a0:
	case 0xe15c4370:
	case 0xbcc4af10: {
		auto value = MTPstring();
		if (!value.read(from, end)) {
			return false;
		}
		payload = (type == 0xd80c25ec)
			? MTP_inlineButtonTypeUrl(value)
			: (type == 0xbcc4af10)
			? MTP_inlineButtonTypeCopy(value)
			: MTP_inlineButtonTypeWebView(value);
	} break;
	case 0xe62bc960: {
		auto data = MTPbytes();
		if (!data.read(from, end)) {
			return false;
		}
		using Flag = MTPDinlineButtonTypeCallback::Flag;
		payload = MTP_inlineButtonTypeCallback(
			MTP_flags((flags & 1) ? Flag::f_requires_password : Flag(0)),
			data);
	} break;
	case 0xf51006f9: {
		auto forwardText = MTPstring();
		auto url = MTPstring();
		auto id = MTPint();
		if (((flags & 1) && !forwardText.read(from, end))
			|| !url.read(from, end)
			|| !id.read(from, end)) {
			return false;
		}
		using Flag = MTPDinlineButtonTypeUrlAuth::Flag;
		payload = MTP_inlineButtonTypeUrlAuth(
			MTP_flags((flags & 1) ? Flag::f_fwd_text : Flag(0)),
			forwardText,
			url,
			id);
	} break;
	case 0x991399fc: {
		auto query = MTPstring();
		auto peers = MTPVector<MTPInlineQueryPeerType>();
		if (!query.read(from, end)
			|| ((flags & 2) && !peers.read(from, end))) {
			return false;
		}
		using Flag = MTPDinlineButtonTypeSwitchInline::Flag;
		payload = MTP_inlineButtonTypeSwitchInline(
			MTP_flags(Flag(flags & 3)),
			query,
			peers);
	} break;
	case 0xc0fd5d09: {
		auto id = MTPlong();
		if (!id.read(from, end)) {
			return false;
		}
		payload = MTP_inlineButtonTypeUserProfile(id);
	} break;
	case 0x89c590f9: payload = MTP_inlineButtonTypeGame(); break;
	case 0x3fa53905: payload = MTP_inlineButtonTypeBuy(); break;
	case 0x7d170cff: payload = MTP_inlineButtonTypeDisabled(); break;
	default: return false;
	}
	using Flag = MTPDkeyboardInlineButton::Flag;
	result = MTP_keyboardInlineButton(
		MTP_flags((flags & (1U << 10)) ? Flag::f_style : Flag(0)),
		style,
		text,
		payload);
	return true;
}

inline bool ReadLegacyInlineMarkup(
		const mtpPrime *&from,
		const mtpPrime *end,
		MTPreplyMarkup &result) {
	auto rowCount = mtpPrime();
	if (!ReadVectorSize(from, end, rowCount)) {
		return false;
	}
	auto rows = QVector<MTPKeyboardInlineButtonRow>();
	for (auto i = 0; i != rowCount; ++i) {
		if (from == end || *from++ != mtpc_keyboardButtonRow) {
			return false;
		}
		auto buttonCount = mtpPrime();
		if (!ReadVectorSize(from, end, buttonCount)) {
			return false;
		}
		auto buttons = QVector<MTPKeyboardInlineButton>();
		for (auto j = 0; j != buttonCount; ++j) {
			auto button = MTPKeyboardInlineButton();
			if (!ReadLegacyInlineButton(from, end, button)) {
				return false;
			}
			buttons.push_back(std::move(button));
		}
		rows.push_back(MTP_keyboardInlineButtonRow(
			MTP_vector<MTPKeyboardInlineButton>(std::move(buttons))));
	}
	result = MTP_replyInlineMarkup(
		MTP_flags(0),
		MTP_vector<MTPKeyboardInlineButtonRow>(std::move(rows)));
	return true;
}

} // namespace NetGram
