-- MyDos protocol dissector for Wireshark / tshark.
--   Load with:  tshark -X lua_script:wireshark/mydos.lua ...
--   or copy to your Wireshark "Personal Lua Plugins" folder.
--
-- MyDos requests/responses are HTTP bodies with Content-Type
-- "application/mydos+json". This dissector registers on that media type, decodes
-- the JSON envelope, and labels every field in the notation of the course notes
-- (Ka, Ks, IDA, N1, E(Kb,[Ks||IDA]) …), with expert warnings for the weaknesses
-- the class is meant to spot: plaintext passcodes, repeated ECB blocks,
-- anonymous Diffie–Hellman, undersized DH groups, and MAC failures.

local proto = Proto("mydos", "MyDos Bank Protocol")

-- ─── Fields (all filterable, e.g.  mydos.level == 5  ||  mydos.op == "transfer") ───
local f = {
  level     = ProtoField.uint8 ("mydos.level",    "Security level"),
  level_name= ProtoField.string("mydos.level_name","Level name"),
  dir       = ProtoField.string("mydos.dir",      "Direction"),
  op        = ProtoField.string("mydos.op",       "Operation"),
  hs        = ProtoField.string("mydos.hs",       "Handshake step"),
  sid       = ProtoField.string("mydos.sid",      "Session id"),
  dev       = ProtoField.string("mydos.dev",      "Device id"),
  alg       = ProtoField.string("mydos.alg",      "Algorithm"),
  seq       = ProtoField.uint32("mydos.seq",      "Sequence number"),
  ts        = ProtoField.string("mydos.ts",       "Timestamp"),
  ts_skew   = ProtoField.string("mydos.ts_skew",  "Timestamp skew"),
  nonce     = ProtoField.string("mydos.nonce",    "Nonce"),
  iv        = ProtoField.string("mydos.iv",       "IV / counter"),
  mac       = ProtoField.string("mydos.mac",      "MAC tag"),
  ct        = ProtoField.string("mydos.ct",       "Ciphertext"),
  ct_block  = ProtoField.string("mydos.ct_block", "Ciphertext block"),
  vig       = ProtoField.string("mydos.vig",      "Vigenere ciphertext"),
  passcode  = ProtoField.string("mydos.passcode", "Passcode (PLAINTEXT)"),
  amount    = ProtoField.string("mydos.amount",   "Amount"),
  to        = ProtoField.string("mydos.to",       "Recipient"),
  user      = ProtoField.string("mydos.user",     "User"),
  sig       = ProtoField.string("mydos.sig",      "Signature"),
  -- DH / STS
  dh_p      = ProtoField.string("mydos.dh.p",     "DH prime p"),
  dh_pbits  = ProtoField.uint32("mydos.dh.pbits", "DH prime size (bits)"),
  dh_g      = ProtoField.string("mydos.dh.g",     "DH generator g"),
  dh_group  = ProtoField.string("mydos.dh.group", "DH group"),
  dh_ya     = ProtoField.string("mydos.dh.YA",    "YA = a^XA mod p"),
  dh_yb     = ProtoField.string("mydos.dh.YB",    "YB = a^XB mod p"),
  dh_na     = ProtoField.string("mydos.dh.NA",    "Nonce NA"),
  dh_nb     = ProtoField.string("mydos.dh.NB",    "Nonce NB"),
  cert_sub  = ProtoField.string("mydos.cert.subject", "Certificate subject"),
  cert_ser  = ProtoField.string("mydos.cert.serial",  "Certificate serial"),
  cert_iss  = ProtoField.string("mydos.cert.issuer",  "Certificate issuer"),
  yA        = ProtoField.string("mydos.sts.yA",   "yA = sigA(bA||bB)"),
  yB        = ProtoField.string("mydos.sts.yB",   "yB = sigB(bB||bA)"),
  err_code  = ProtoField.string("mydos.error.code",   "Error code"),
  err_msg   = ProtoField.string("mydos.error.message","Error message"),
}
local fa = {}
for _, v in pairs(f) do fa[#fa + 1] = v end
proto.fields = fa

-- ─── Expert info ───
local e = {
  plaintext = ProtoExpert.new("mydos.expert.plaintext", "Credential/data sent in cleartext", expert.group.SECURITY, expert.severity.WARN),
  ecb       = ProtoExpert.new("mydos.expert.ecb", "Repeated ECB ciphertext block (block independence leak)", expert.group.SECURITY, expert.severity.WARN),
  anon_dh   = ProtoExpert.new("mydos.expert.anondh", "Anonymous Diffie-Hellman: no entity authentication (MITM possible)", expert.group.SECURITY, expert.severity.WARN),
  weak_dh   = ProtoExpert.new("mydos.expert.weakdh", "Undersized DH group: discrete log is feasible", expert.group.SECURITY, expert.severity.ERROR),
  no_mac    = ProtoExpert.new("mydos.expert.nomac", "Encryption without a MAC: ciphertext is malleable", expert.group.SECURITY, expert.severity.WARN),
  crc       = ProtoExpert.new("mydos.expert.crc", "CRC32 used as integrity check: forgeable, not cryptographic", expert.group.SECURITY, expert.severity.WARN),
  err       = ProtoExpert.new("mydos.expert.err", "Server returned a protocol error", expert.group.RESPONSE_CODE, expert.severity.NOTE),
}
proto.experts = { e.plaintext, e.ecb, e.anon_dh, e.weak_dh, e.no_mac, e.crc, e.err }

-- ─── Minimal JSON decoder (Wireshark Lua has no json.decode) ───
local function json_decode(s)
  local i = 1
  local function skip() while i <= #s and s:sub(i, i):match("[ \t\r\n]") do i = i + 1 end end
  local parse_value
  local function parse_string()
    i = i + 1
    local out = {}
    while i <= #s do
      local c = s:sub(i, i)
      if c == '"' then i = i + 1; break
      elseif c == '\\' then
        local n = s:sub(i + 1, i + 1)
        local map = { ['"'] = '"', ['\\'] = '\\', ['/'] = '/', b = '\b', f = '\f', n = '\n', r = '\r', t = '\t' }
        if n == 'u' then out[#out + 1] = '?'; i = i + 6
        else out[#out + 1] = map[n] or n; i = i + 2 end
      else out[#out + 1] = c; i = i + 1 end
    end
    return table.concat(out)
  end
  local function parse_number()
    local j = i
    while i <= #s and s:sub(i, i):match("[%-%+%d%.eE]") do i = i + 1 end
    return tonumber(s:sub(j, i - 1))
  end
  local function parse_object()
    local o = {}; i = i + 1; skip()
    if s:sub(i, i) == '}' then i = i + 1; return o end
    while true do
      skip(); local k = parse_string(); skip(); i = i + 1 -- colon
      skip(); o[k] = parse_value(); skip()
      local c = s:sub(i, i); i = i + 1
      if c == '}' then break end
    end
    return o
  end
  local function parse_array()
    local a = {}; i = i + 1; skip()
    if s:sub(i, i) == ']' then i = i + 1; return a end
    while true do
      skip(); a[#a + 1] = parse_value(); skip()
      local c = s:sub(i, i); i = i + 1
      if c == ']' then break end
    end
    return a
  end
  parse_value = function()
    skip(); local c = s:sub(i, i)
    if c == '{' then return parse_object()
    elseif c == '[' then return parse_array()
    elseif c == '"' then return parse_string()
    elseif c == 't' then i = i + 4; return true
    elseif c == 'f' then i = i + 5; return false
    elseif c == 'n' then i = i + 4; return nil
    else return parse_number() end
  end
  local ok, res = pcall(parse_value)
  if ok then return res else return nil end
end

local LEVEL_NAMES = {
  [0] = "Plaintext", [1] = "Vigenere", [2] = "ECB", [3] = "CBC/CTR no-MAC",
  [4] = "Encrypt-then-MAC", [5] = "Anonymous DH", [6] = "Station-to-Station", [7] = "TLS 1.3",
}

local function add_str(tree, field, parent, key)
  if parent[key] ~= nil then tree:add(field, tostring(parent[key])) end
end

local function split_blocks(tree, hexstr, blocklen)
  -- blocklen in hex chars (16 = DES 8-byte, 32 = AES 16-byte)
  local seen = {}
  local dup = false
  local n = math.floor(#hexstr / blocklen)
  for b = 0, n - 1 do
    local blk = hexstr:sub(b * blocklen + 1, (b + 1) * blocklen)
    local label = string.format("block %d: %s", b + 1, blk)
    local node = tree:add(f.ct_block, blk)
    node:set_text(label)
    if seen[blk] then dup = true; node:append_text("  <-- repeats block " .. seen[blk]) end
    seen[blk] = b + 1
  end
  return dup
end

local function dissect(tvb, pinfo, root)
  local s = tvb:raw()
  local obj = json_decode(s)
  if type(obj) ~= "table" then return 0 end

  pinfo.cols.protocol = "MyDos"
  local tree = root:add(proto, tvb(), "MyDos Bank Protocol")

  local lvl = tonumber(obj.lvl)
  if lvl ~= nil then
    tree:add(f.level, lvl)
    tree:add(f.level_name, LEVEL_NAMES[lvl] or "?")
  end
  -- direction: requests carry op/handshake-from-client; responses carry ok/error/hs2/4
  local is_req = (obj.msg and obj.msg.op) or obj.vig or (obj.hs and (obj.hs == "kex1" or obj.hs == "dh1" or obj.hs == "sts1" or obj.hs == "sts3")) or (obj.ct and not obj.error)
  add_str(tree, f.sid, obj, "sid")
  add_str(tree, f.dev, obj, "dev")
  add_str(tree, f.alg, obj, "alg")

  local info = "L" .. tostring(lvl or "?")

  -- Handshake messages
  if obj.hs then
    tree:add(f.hs, obj.hs)
    info = info .. " handshake " .. obj.hs
    add_str(tree, f.dh_group, obj, "group")
    if obj.p then
      tree:add(f.dh_p, tostring(obj.p))
      local bits = math.floor(#tostring(obj.p) * 4)
      local bn = tree:add(f.dh_pbits, bits)
      if bits < 512 then bn:add_proto_expert_info(e.weak_dh, "p is only " .. bits .. " bits") end
    end
    add_str(tree, f.dh_g, obj, "g")
    add_str(tree, f.dh_ya, obj, "YA")
    add_str(tree, f.dh_yb, obj, "YB")
    if obj.bA then tree:add(f.dh_ya, tostring(obj.bA)) end
    if obj.bB then tree:add(f.dh_yb, tostring(obj.bB)) end
    add_str(tree, f.dh_na, obj, "NA")
    add_str(tree, f.dh_nb, obj, "NB")
    if obj.yA then tree:add(f.yA, tostring(obj.yA)) end
    if obj.yB then tree:add(f.yB, tostring(obj.yB)) end
    for _, cj in ipairs({ obj.certB, obj.certA }) do
      if type(cj) == "table" then
        local ct = tree:add(proto, tvb(), "Certificate")
        ct:add(f.cert_sub, tostring(cj.subject)); ct:add(f.cert_ser, tostring(cj.serial)); ct:add(f.cert_iss, tostring(cj.issuer))
      end
    end
    if obj.hs == "dh1" or obj.hs == "dh2" then
      tree:add_proto_expert_info(e.anon_dh)
    end
  end

  -- L0 plaintext message
  if obj.msg then
    local m = obj.msg
    if m.op then tree:add(f.op, m.op); info = info .. " " .. m.op end
    if m.passcode then tree:add(f.passcode, m.passcode):add_proto_expert_info(e.plaintext, "passcode = " .. m.passcode) end
    if m.user then tree:add(f.user, m.user) end
    if m.amt then tree:add(f.amount, m.amt) end
    if m.to then tree:add(f.to, m.to) end
    if m.balance then tree:add(f.amount, tostring(m.balance)) end
    if m.error then tree:add(f.err_code, tostring(m.error.code)) end
  end

  -- L1 Vigenere
  if obj.vig then
    tree:add(f.vig, obj.vig)
    tree:add_proto_expert_info(e.plaintext, "Vigenere key is shipped in the app bundle")
    info = info .. " vigenere"
  end

  -- Ciphertext envelopes (L2+)
  if obj.ct then
    local block = (obj.alg and obj.alg:find("DES")) and 16 or 32
    local ctree = tree:add(f.ct, obj.ct)
    if obj.fmt == "record" then
      ctree:append_text("  (Paar 5-block transfer record)")
      local dup = split_blocks(ctree, obj.ct, block)
      if dup then ctree:add_proto_expert_info(e.ecb, "identical plaintext blocks leak as identical ciphertext") end
    elseif obj.alg and obj.alg:find("ECB") then
      local dup = split_blocks(ctree, obj.ct, block)
      if dup then ctree:add_proto_expert_info(e.ecb) end
    end
  end

  add_str(tree, f.iv, obj, "iv")
  add_str(tree, f.nonce, obj, "nonce")
  if obj.seq ~= nil then tree:add(f.seq, obj.seq) end
  if obj.ts ~= nil then
    local tnode = tree:add(f.ts, tostring(obj.ts))
    local now = os.time() * 1000
    local skew = math.floor((now - tonumber(obj.ts)) / 1000)
    tree:add(f.ts_skew, string.format("%+d s (vs. capture host clock)", skew))
  end
  if obj.mac then
    tree:add(f.mac, obj.mac)
    if obj.alg and obj.alg:find("CRC32") then tree:add_proto_expert_info(e.crc) end
  end
  if obj.sig then tree:add(f.sig, obj.sig) end

  -- IV present but no MAC field → malleable (L3)
  if obj.iv and not obj.mac and lvl == 3 then
    tree:add_proto_expert_info(e.no_mac)
  end

  -- Errors
  if obj.error then
    local et = tree:add(proto, tvb(), "Error: " .. tostring(obj.error.code))
    et:add(f.err_code, tostring(obj.error.code))
    et:add(f.err_msg, tostring(obj.error.message))
    et:add_proto_expert_info(e.err, tostring(obj.error.code) .. ": " .. tostring(obj.error.message))
    info = info .. " ERROR " .. tostring(obj.error.code)
  elseif obj.ok ~= nil or obj.msg then
    info = info .. (is_req and "" or " [resp]")
  end

  pinfo.cols.info:set(info)
  return tvb:len()
end

-- Wrap the body so a parse error on one packet never aborts the whole capture.
function proto.dissector(tvb, pinfo, root)
  if tvb:len() == 0 then return 0 end
  local ok, res = pcall(dissect, tvb, pinfo, root)
  if ok then return res end
  pinfo.cols.protocol = "MyDos"
  pinfo.cols.info:set("MyDos (dissector error: " .. tostring(res) .. ")")
  return tvb:len()
end

-- Register on the MyDos media type, so Wireshark's HTTP dissector hands us the body.
-- The table is "media_type" (older builds) — fall back to "media" just in case.
local media = DissectorTable.get("media_type") or DissectorTable.get("media")
media:add("application/mydos+json", proto)
