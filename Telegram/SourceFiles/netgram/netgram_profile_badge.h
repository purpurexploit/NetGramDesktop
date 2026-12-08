#pragma once

class PeerData;

namespace Info::Profile {

[[nodiscard]] rpl::producer<bool> NetGramTesterValue(not_null<PeerData*> peer);

} // namespace Info::Profile
