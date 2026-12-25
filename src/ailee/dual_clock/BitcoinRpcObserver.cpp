#include "ailee/dual_clock/BitcoinRpcObserver.hpp"
#include <algorithm>
#include <curl/curl.h>
#include <fstream>
#include <iomanip>
#include <json/json.h>
#include <locale>
#include <set>
#include <sstream>

namespace ailee::dual_clock {

namespace {

const std::set<std::string>& allowed_read_only_methods() {
    static const std::set<std::string> kAllowed = {
        "getblockchaininfo",
        "getblockcount",
        "getblockhash",
        "getblockheader",
        "getblock",
        "getchaintips"
    };
    return kAllowed;
}

size_t write_callback(void* contents, size_t size, size_t nmemb, std::string* out) {
    constexpr size_t kMaxRpcResponseBytes = 64ULL * 1024ULL * 1024ULL;
    const size_t total = size * nmemb;
    if (out->size() + total > kMaxRpcResponseBytes) {
        return 0; // Abort transfer cleanly on oversized response
    }
    out->append(static_cast<const char*>(contents), total);
    return total;
}

std::string trim_right_ws(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

bool is_loopback_rpc_url(const std::string& url) {
    auto scheme_pos = url.find("://");
    if (scheme_pos == std::string::npos) return false;
    std::string rest = url.substr(scheme_pos + 3);
    auto at_pos = rest.find('@');
    if (at_pos != std::string::npos) rest = rest.substr(at_pos + 1);
    auto slash_pos = rest.find('/');
    if (slash_pos != std::string::npos) rest = rest.substr(0, slash_pos);
    if (!rest.empty() && rest.front() == '[') {
        auto close = rest.find(']');
        std::string host = (close != std::string::npos) ? rest.substr(1, close - 1) : rest;
        return host == "::1";
    }
    auto colon_pos = rest.find(':');
    std::string host = (colon_pos != std::string::npos) ? rest.substr(0, colon_pos) : rest;
    std::transform(host.begin(), host.end(), host.begin(), ::tolower);
    return host == "localhost" || host == "127.0.0.1";
}

bool ensure_curl_initialized() {
    static const bool initialized = (curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
    return initialized;
}

bool parse_json_string(const std::string& raw, Json::Value& out, std::string* err) {
    Json::CharReaderBuilder builder;
    std::string errs;
    std::istringstream iss(raw);
    if (!Json::parseFromStream(builder, iss, &out, &errs)) {
        if (err) *err = "Invalid JSON: " + errs;
        return false;
    }
    return true;
}

std::string dump_json_compact(const Json::Value& val) {
    Json::StreamWriterBuilder writer;
    writer["indentation"] = "";
    return Json::writeString(writer, val);
}

} // namespace

// ---------------------------------------------------------------------------
// SimulatedChainObserver
// ---------------------------------------------------------------------------

std::string SimulatedChainObserver::format_work_hex(uint64_t work_units) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::setw(64) << std::setfill('0') << std::hex << work_units;
    return oss.str();
}

std::string SimulatedChainObserver::make_block_hash(
    uint64_t height,
    const std::string& prev_hash,
    uint64_t nonce
) {
    return sha256_hex("AILEE_SIM_BLOCK|" + std::to_string(height) + "|" + prev_hash + "|" + std::to_string(nonce));
}

SimulatedChainObserver::SimulatedChainObserver() {
    ExternalBlockObservation genesis;
    genesis.height = 0;
    genesis.prev_block_hash = std::string(64, '0');
    genesis.block_hash = make_block_hash(0, genesis.prev_block_hash, 0);
    genesis.chainwork = format_work_hex(2);
    genesis.confirmations = 1;
    genesis.chain_name = "simulated";
    genesis.informational_block_time = 1700000000;
    genesis.connected = true;

    tip_height_ = 0;
    tip_work_ = 2;
    active_hashes_.push_back(genesis.block_hash);
    blocks_by_hash_[genesis.block_hash] = genesis;
}

bool SimulatedChainObserver::is_method_allowed(const std::string& method) const {
    return allowed_read_only_methods().count(method) > 0;
}

ExternalBlockObservation SimulatedChainObserver::mine_next_block(uint64_t work_increment) {
    const uint64_t next_height = tip_height_ + 1;
    const std::string& prev_hash = active_hashes_.back();
    const uint64_t inc = std::max<uint64_t>(1, work_increment);
    tip_work_ += inc;

    ExternalBlockObservation blk;
    blk.height = next_height;
    blk.prev_block_hash = prev_hash;
    blk.block_hash = make_block_hash(next_height, prev_hash, ++branch_nonce_);
    blk.chainwork = format_work_hex(tip_work_);
    blk.confirmations = 1;
    blk.chain_name = "simulated";
    blk.informational_block_time = 1700000000 + next_height * 600;
    blk.connected = true;

    active_hashes_.push_back(blk.block_hash);
    blocks_by_hash_[blk.block_hash] = blk;
    tip_height_ = next_height;

    for (size_t h = 0; h < active_hashes_.size(); ++h) {
        blocks_by_hash_[active_hashes_[h]].confirmations = (tip_height_ - h) + 1;
    }
    return blk;
}

std::vector<ExternalBlockObservation> SimulatedChainObserver::trigger_reorg(
    uint64_t fork_height,
    uint64_t new_branch_length,
    uint64_t work_per_block
) {
    if (fork_height >= active_hashes_.size() || new_branch_length == 0) {
        return {};
    }

    for (size_t h = fork_height + 1; h < active_hashes_.size(); ++h) {
        blocks_by_hash_[active_hashes_[h]].confirmations = 0;
        blocks_by_hash_[active_hashes_[h]].connected = false;
    }

    const std::string fork_hash = active_hashes_[fork_height];
    const auto& fork_blk = blocks_by_hash_.at(fork_hash);
    uint64_t work = std::stoull(fork_blk.chainwork.substr(48), nullptr, 16);

    const uint64_t min_needed_per_block =
        ((tip_work_ > work ? (tip_work_ - work) : 0) / new_branch_length) + 2;
    const uint64_t step_work = std::max(work_per_block, min_needed_per_block);

    active_hashes_.resize(fork_height + 1);
    tip_height_ = fork_height;
    tip_work_ = work;

    std::vector<ExternalBlockObservation> created;
    for (uint64_t i = 0; i < new_branch_length; ++i) {
        created.push_back(mine_next_block(step_work));
    }
    return created;
}

bool SimulatedChainObserver::get_chain_info(
    std::string& out_chain,
    uint64_t& out_height,
    std::string& out_best_hash,
    std::string* err
) {
    if (!available_) {
        if (err) *err = "Simulated Bitcoin node is unavailable";
        return false;
    }
    out_chain = "simulated";
    out_height = tip_height_;
    out_best_hash = active_hashes_.back();
    return true;
}

bool SimulatedChainObserver::get_block_by_height(
    uint64_t height,
    ExternalBlockObservation& out_block,
    std::string* err
) {
    if (!available_) {
        if (err) *err = "Simulated Bitcoin node is unavailable";
        return false;
    }
    if (height >= active_hashes_.size()) {
        if (err) *err = "Block height out of range";
        return false;
    }
    out_block = blocks_by_hash_.at(active_hashes_[height]);
    out_block.confirmations = (tip_height_ - height) + 1;
    out_block.connected = true;
    return true;
}

bool SimulatedChainObserver::get_block_by_hash(
    const std::string& block_hash,
    ExternalBlockObservation& out_block,
    std::string* err
) {
    if (!available_) {
        if (err) *err = "Simulated Bitcoin node is unavailable";
        return false;
    }
    const std::string norm = normalize_hex_64(block_hash);
    auto it = blocks_by_hash_.find(norm);
    if (it == blocks_by_hash_.end()) {
        if (err) *err = "Block hash not found";
        return false;
    }
    out_block = it->second;
    if (out_block.height < active_hashes_.size() && active_hashes_[out_block.height] == norm) {
        out_block.confirmations = (tip_height_ - out_block.height) + 1;
        out_block.connected = true;
    } else {
        out_block.confirmations = 0;
        out_block.connected = false;
    }
    return true;
}

bool SimulatedChainObserver::record_commitment_in_block(
    const std::string& block_hash,
    const std::string& commitment_hex,
    const std::string& txid_hex
) {
    const std::string norm_blk = normalize_hex_64(block_hash);
    const std::string norm_comm = normalize_hex_64(commitment_hex);
    if (blocks_by_hash_.count(norm_blk) == 0 || !is_hex_64(norm_comm)) {
        return false;
    }
    const std::string tid = txid_hex.empty()
        ? sha256_hex("AILEE_SIM_SETTLEMENT_TX|" + norm_blk + "|" + norm_comm)
        : normalize_hex_64(txid_hex);
    if (!is_hex_64(tid)) return false;
    block_commitments_[norm_blk][norm_comm] = tid;
    return true;
}

bool SimulatedChainObserver::verify_commitment_in_block(
    const std::string& block_hash,
    const std::string& commitment_hex,
    std::string& out_txid,
    std::string* err
) {
    if (!available_) {
        if (err) *err = "Simulated Bitcoin node is unavailable";
        return false;
    }
    const std::string norm_blk = normalize_hex_64(block_hash);
    const std::string norm_comm = normalize_hex_64(commitment_hex);
    auto bit = blocks_by_hash_.find(norm_blk);
    if (bit == blocks_by_hash_.end() || !bit->second.connected) {
        if (err) *err = "Block not connected on active simulated branch";
        return false;
    }
    auto cit = block_commitments_.find(norm_blk);
    if (cit == block_commitments_.end()) return false;
    auto tit = cit->second.find(norm_comm);
    if (tit == cit->second.end()) return false;
    out_txid = tit->second;
    return true;
}

// ---------------------------------------------------------------------------
// BitcoinCoreRpcObserver
// ---------------------------------------------------------------------------

BitcoinCoreRpcObserver::BitcoinCoreRpcObserver(const BitcoinRpcEndpointConfig& config)
    : config_(config) {
    (void)ensure_curl_initialized();
}

bool BitcoinCoreRpcObserver::is_method_allowed(const std::string& method) const {
    return allowed_read_only_methods().count(method) > 0;
}

bool BitcoinCoreRpcObserver::validate_config(std::string* err) const {
    if (config_.mode == OperatingMode::SIMULATED) {
        if (err) *err = "BitcoinCoreRpcObserver cannot run in SIMULATED mode (no mock/mainnet conflation)";
        return false;
    }
    if (config_.mode == OperatingMode::MAINNET_READ_ONLY && !config_.opt_in_mainnet_read_only) {
        if (err) *err = "MAINNET_READ_ONLY requires explicit opt_in_mainnet_read_only=true";
        return false;
    }
    if (config_.rpc_url.empty()) {
        if (err) *err = "Bitcoin RPC URL must be explicitly configured";
        return false;
    }
    if (config_.mode == OperatingMode::MAINNET_READ_ONLY &&
        config_.rpc_url.rfind("https://", 0) != 0 &&
        !is_loopback_rpc_url(config_.rpc_url)) {
        if (err) *err = "MAINNET_READ_ONLY remote RPC requires https:// TLS transport";
        return false;
    }
    return true;
}

bool BitcoinCoreRpcObserver::resolve_credentials(
    std::string& out_user,
    std::string& out_pass,
    std::string* err
) const {
    if (!config_.rpc_user.empty() || !config_.rpc_password.empty()) {
        out_user = config_.rpc_user;
        out_pass = config_.rpc_password;
        return true;
    }
    if (!config_.cookie_file_path.empty()) {
        std::ifstream in(config_.cookie_file_path);
        if (!in.is_open()) {
            if (err) *err = "Failed to read Bitcoin cookie file: " + config_.cookie_file_path;
            return false;
        }
        std::string line;
        std::getline(in, line);
        line = trim_right_ws(std::move(line));
        const size_t colon = line.find(':');
        if (colon == std::string::npos) {
            if (err) *err = "Malformed Bitcoin cookie file format";
            return false;
        }
        out_user = line.substr(0, colon);
        out_pass = trim_right_ws(line.substr(colon + 1));
        return true;
    }
    if (err) *err = "External Bitcoin RPC credentials or cookie_file_path required";
    return false;
}

bool BitcoinCoreRpcObserver::verify_chain_matches_mode(const std::string& chain_name, std::string* err) const {
    if (config_.mode == OperatingMode::REGTEST_OBSERVATION && chain_name != "regtest") {
        if (err) *err = "Mode/chain mismatch: REGTEST_OBSERVATION refused non-regtest chain '" + chain_name + "'";
        return false;
    }
    if (config_.mode == OperatingMode::MAINNET_READ_ONLY && chain_name != "main") {
        if (err) *err = "Mode/chain mismatch: MAINNET_READ_ONLY refused non-main chain '" + chain_name + "'";
        return false;
    }
    return true;
}

bool BitcoinCoreRpcObserver::call_read_only_rpc(
    const std::string& method,
    const std::string& params_json,
    std::string& out_result_json,
    std::string* err
) {
    if (!validate_config(err)) {
        return false;
    }
    if (!is_method_allowed(method)) {
        if (err) {
            *err = "Method '" + method + "' blocked: observation modes forbid wallet/tx/signing authority";
        }
        return false;
    }

    std::string user;
    std::string pass;
    if (!resolve_credentials(user, pass, err)) {
        return false;
    }

    if (!ensure_curl_initialized()) {
        if (err) *err = "libcurl initialization failed";
        return false;
    }

    CURL* curl = curl_easy_init();
    if (!curl) {
        if (err) *err = "curl_easy_init failed";
        return false;
    }

    const std::string payload =
        "{\"jsonrpc\":\"1.0\",\"id\":\"ailee-dual-clock\",\"method\":\"" +
        method + "\",\"params\":" + params_json + "}";

    std::string response_buf;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "content-type: text/plain;");

    curl_easy_setopt(curl, CURLOPT_URL, config_.rpc_url.c_str());
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#endif
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
    curl_easy_setopt(curl, CURLOPT_USERPWD, (user + ":" + pass).c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_buf);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(config_.timeout_seconds));

    const CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        if (err) *err = std::string("Bitcoin RPC connection failed: ") + curl_easy_strerror(res);
        return false;
    }
    if (http_code != 200) {
        if (err) *err = "Bitcoin RPC HTTP error " + std::to_string(http_code);
        return false;
    }

    Json::Value j;
    if (!parse_json_string(response_buf, j, err)) {
        return false;
    }
    if (!j.isObject()) {
        if (err) *err = "Bitcoin RPC response is not a JSON object";
        return false;
    }
    if (j.isMember("error") && !j["error"].isNull()) {
        if (err) *err = "Bitcoin RPC error: " + dump_json_compact(j["error"]);
        return false;
    }
    if (!j.isMember("result") || j["result"].isNull()) {
        if (err) *err = "Bitcoin RPC null result";
        return false;
    }
    out_result_json = dump_json_compact(j["result"]);
    return true;
}

bool BitcoinCoreRpcObserver::get_chain_info(
    std::string& out_chain,
    uint64_t& out_height,
    std::string& out_best_hash,
    std::string* err
) {
    std::string result_json;
    if (!call_read_only_rpc("getblockchaininfo", "[]", result_json, err)) {
        return false;
    }
    Json::Value j;
    if (!parse_json_string(result_json, j, err)) {
        return false;
    }
    if (!j.isObject() || !j["chain"].isString() || !j["blocks"].isNumeric() || !j["bestblockhash"].isString()) {
        if (err) *err = "Malformed getblockchaininfo payload";
        return false;
    }
    const std::string chain = j["chain"].asString();
    if (!verify_chain_matches_mode(chain, err)) {
        return false;
    }
    out_chain = chain;
    out_height = j["blocks"].asUInt64();
    out_best_hash = normalize_hex_64(j["bestblockhash"].asString());
    return is_hex_64(out_best_hash);
}

bool BitcoinCoreRpcObserver::get_block_by_height(
    uint64_t height,
    ExternalBlockObservation& out_block,
    std::string* err
) {
    std::string hash_json;
    if (!call_read_only_rpc("getblockhash", "[" + std::to_string(height) + "]", hash_json, err)) {
        return false;
    }
    Json::Value j;
    if (!parse_json_string(hash_json, j, err) || !j.isString()) {
        if (err && err->empty()) *err = "Malformed getblockhash payload";
        return false;
    }
    return get_block_by_hash(j.asString(), out_block, err);
}

bool BitcoinCoreRpcObserver::get_block_by_hash(
    const std::string& block_hash,
    ExternalBlockObservation& out_block,
    std::string* err
) {
    std::string chain;
    uint64_t tip_height = 0;
    std::string best_hash;
    if (!get_chain_info(chain, tip_height, best_hash, err)) {
        return false;
    }

    const std::string norm_hash = normalize_hex_64(block_hash);
    if (!is_hex_64(norm_hash)) {
        if (err) *err = "Invalid block hash format";
        return false;
    }

    std::string header_json;
    if (!call_read_only_rpc("getblockheader", "[\"" + norm_hash + "\", true]", header_json, err)) {
        return false;
    }

    Json::Value j;
    if (!parse_json_string(header_json, j, err)) {
        return false;
    }
    if (!j.isObject() || !j["height"].isNumeric() || !j["hash"].isString() || !j["chainwork"].isString()) {
        if (err) *err = "Malformed getblockheader payload";
        return false;
    }

    const int64_t raw_confs = j.isMember("confirmations") && j["confirmations"].isNumeric()
        ? j["confirmations"].asInt64()
        : -1;
    out_block.height = j["height"].asUInt64();
    out_block.block_hash = normalize_hex_64(j["hash"].asString());
    out_block.prev_block_hash = (j.isMember("previousblockhash") && j["previousblockhash"].isString())
        ? normalize_hex_64(j["previousblockhash"].asString())
        : std::string(64, '0');
    out_block.chainwork = normalize_hex_64(j["chainwork"].asString());
    out_block.confirmations = raw_confs > 0 ? static_cast<uint64_t>(raw_confs) : 0;
    out_block.connected = raw_confs > 0;
    out_block.chain_name = chain;
    out_block.informational_block_time = (j.isMember("time") && j["time"].isNumeric()) ? j["time"].asUInt64() : 0;
    return out_block.valid_format();
}

bool BitcoinCoreRpcObserver::verify_commitment_in_block(
    const std::string& block_hash,
    const std::string& commitment_hex,
    std::string& out_txid,
    std::string* err
) {
    const std::string norm_hash = normalize_hex_64(block_hash);
    const std::string norm_comm = normalize_hex_64(commitment_hex);
    if (!is_hex_64(norm_hash) || !is_hex_64(norm_comm)) {
        if (err) *err = "Invalid hash/commitment format";
        return false;
    }
    std::string block_json;
    if (!call_read_only_rpc("getblock", "[\"" + norm_hash + "\", 2]", block_json, err)) {
        return false;
    }
    Json::Value blk;
    if (!parse_json_string(block_json, blk, err) || !blk.isObject()) {
        return false;
    }
    if (!blk["hash"].isString() || normalize_hex_64(blk["hash"].asString()) != norm_hash ||
        !blk["confirmations"].isIntegral() || blk["confirmations"].asInt64() <= 0) {
        return false;
    }
    if (!blk.isMember("tx") || !blk["tx"].isArray()) {
        return false;
    }
    for (const auto& tx : blk["tx"]) {
        if (!tx.isObject()) continue;
        // 1. Canonical OP_RETURN PUSH32 <32-byte commitment>
        if (tx.isMember("vout") && tx["vout"].isArray()) {
            for (const auto& vout : tx["vout"]) {
                if (!vout.isObject() || !vout.isMember("scriptPubKey")) continue;
                const auto& spk = vout["scriptPubKey"];
                std::string hex_str = spk["hex"].isString() ? spk["hex"].asString() : "";
                std::transform(hex_str.begin(), hex_str.end(), hex_str.begin(), ::tolower);
                if (hex_str == "6a20" + norm_comm && tx["txid"].isString()) {
                    out_txid = normalize_hex_64(tx["txid"].asString());
                    return is_hex_64(out_txid);
                }
            }
        }
        // 2. Canonical Taproot script-path witness reveal: OP_FALSE OP_IF PUSH32 <comm> OP_ENDIF
        if (tx.isMember("vin") && tx["vin"].isArray()) {
            for (const auto& vin : tx["vin"]) {
                if (!vin.isObject() || !vin.isMember("txinwitness") || !vin["txinwitness"].isArray()) continue;
                for (const auto& item : vin["txinwitness"]) {
                    if (!item.isString()) continue;
                    std::string w_hex = item.asString();
                    std::transform(w_hex.begin(), w_hex.end(), w_hex.begin(), ::tolower);
                    if (w_hex == "006320" + norm_comm + "68" && tx["txid"].isString()) {
                        out_txid = normalize_hex_64(tx["txid"].asString());
                        return is_hex_64(out_txid);
                    }
                }
            }
        }
    }
    return false;
}

} // namespace ailee::dual_clock
