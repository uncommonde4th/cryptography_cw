#pragma once

namespace crypto {

enum class algorithm { serpent, twofish };

enum class mode_kind { ecb, cbc, pcbc, cfb, ofb, ctr, random_delta };

enum class padding_kind { zeros, ansi_x923, pkcs7, iso_10126 };

} // namespace crypto
