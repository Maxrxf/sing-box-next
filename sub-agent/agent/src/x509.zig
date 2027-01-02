//! Self-signed X.509 v3 certificates (RFC 5280), P-256 only.
//!
//! The TBSCertificate encoder is adapted from baskingspot/crypto
//! (Apache License 2.0), src/x509.zig. Changes from the original:
//! P-384, Ed25519 and the `issueDer` test-CA path are removed, along
//! with its backend/entropy/key_encode dependencies; signing uses the
//! standard library (`std.crypto.sign.ecdsa.EcdsaP256Sha256`,
//! deterministic, RFC 6979) and the SubjectPublicKeyInfo is a fixed
//! P-256 prefix plus the uncompressed point. No third-party code is
//! linked; this file and der.zig are the adapted encoder.
//!
//! Only the two certificate shapes this project needs are produced:
//! end-entity leaves (hy2/tuic, SAN = SNI, clients pin the leaf
//! fingerprint) and CA certificates (naive's long-lived self-signed
//! cert). The caller supplies key, serial, validity and names; the
//! encoder needs no clock, entropy, files or allocator.

const std = @import("std");
const ascii = std.ascii;
const mem = std.mem;
const testing = std.testing;
const epoch = std.time.epoch;
const der = @import("der.zig");
const Writer = der.Writer;

pub const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
pub const KeyPair = Ecdsa.KeyPair;

/// One subject alternative name.
pub const San = union(enum) {
    /// A name that passes `isValidDnsName`.
    dns: []const u8,
    /// Address bytes in network order.
    ip4: [4]u8,
    ip6: [16]u8,
};

pub const Kind = enum {
    /// `basicConstraints` CA:FALSE, `keyUsage` digitalSignature.
    end_entity,
    /// `basicConstraints` CA:TRUE, `keyUsage` digitalSignature and
    /// keyCertSign, for a verifier that wants the certificate as its
    /// own trust anchor to be a CA.
    ca,
};

pub const Template = struct {
    key_pair: KeyPair,
    /// An unsigned big-endian integer, not zero, that DER encodes in
    /// at most `serial_len_max` octets (RFC 5280 §4.1.2.2). Leading
    /// zeros are dropped.
    serial: []const u8,
    /// Unix seconds, from 0 through `time_max`.
    not_before: i64,
    /// Unix seconds, from `not_before` through `time_max`.
    not_after: i64,
    /// The only attribute of both subject and issuer.
    common_name: []const u8,
    /// Empty omits the `subjectAltName` extension.
    subject_alt_names: []const San = &.{},
    /// Emit `extendedKeyUsage` serverAuth. Leaves serving TLS want
    /// this; CA certificates leave it off (unrestricted).
    server_auth: bool = false,
    kind: Kind = .end_entity,
};

pub const Error = error{
    BufferTooShort,
    InvalidPrivateKey,
    InvalidSerial,
    InvalidValidity,
    InvalidCommonName,
    InvalidDnsName,
};

pub const serial_len_max = 20;
/// 9999-12-31T23:59:59Z.
pub const time_max = 253_402_300_799;
pub const common_name_chars_max = 64;
pub const dns_name_len_max = 253;
pub const dns_label_len_max = 63;

/// Everything but the subject alternative names, with the longest
/// serial and common name.
const fixed_der_len_max = 1024;

const tag_boolean = 0x01;
const tag_integer = 0x02;
const tag_bit_string = 0x03;
const tag_octet_string = 0x04;
const tag_utf8_string = 0x0c;
const tag_utc_time = 0x17;
const tag_generalized_time = 0x18;
const tag_sequence = 0x30;
const tag_set = 0x31;
const tag_san_dns = 0x82;
const tag_san_ip = 0x87;
const tag_version = 0xa0;
const tag_extensions = 0xa3;

/// `[0] { INTEGER 2 }`: v3.
const version_v3 = [_]u8{ tag_version, 0x03, tag_integer, 0x01, 0x02 };
/// `ecdsa-with-SHA256`, parameters absent (RFC 5758 §3.2).
const algorithm_ecdsa_p256_sha256 = [_]u8{
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
};
/// SubjectPublicKeyInfo prefix for id-ecPublicKey / prime256v1,
/// ending with the BIT STRING header and unused-bit count; the
/// 65-byte uncompressed point follows.
const spki_p256_prefix = [_]u8{
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, 0x03, 0x42, 0x00,
};
const oid_common_name = [_]u8{ 0x06, 0x03, 0x55, 0x04, 0x03 };
const oid_server_auth = [_]u8{ 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };

/// The last arc of each `id-ce` (2.5.29) extension written here.
const ExtensionId = enum(u8) {
    subject_key_identifier = 14,
    key_usage = 15,
    subject_alt_name = 17,
    basic_constraints = 19,
    ext_key_usage = 37,
};

const KeyIdentifier = [20]u8;
const Criticality = enum { critical, non_critical };

const Extension = struct {
    sequence: Writer.Mark,
    value: Writer.Mark,
};

/// A common name is non-empty UTF-8 of at most 64 characters
/// (RFC 5280 `ub-common-name`) with no C0 or C1 control characters.
pub fn isValidCommonName(common_name: []const u8) bool {
    const view = std.unicode.Utf8View.init(common_name) catch return false;
    var it = view.iterator();
    var count: u32 = 0;
    while (it.nextCodepoint()) |cp| {
        if (cp < 0x20) return false;
        if (cp >= 0x7f and cp <= 0x9f) return false;
        count += 1;
        if (count > common_name_chars_max) return false;
    }
    return count != 0;
}

/// A DNS name in RFC 5280 §4.2.1.6 preferred name syntax: letter,
/// digit, and hyphen labels of 1 to 63 bytes, at most 253 bytes in
/// all, with an optional leading `*.` wildcard label and no
/// trailing dot.
pub fn isValidDnsName(name: []const u8) bool {
    if (name.len > dns_name_len_max) return false;
    const rest = if (mem.startsWith(u8, name, "*.")) name[2..] else name;
    var labels = mem.splitScalar(u8, rest, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > dns_label_len_max) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| {
            if (!ascii.isAlphanumeric(c) and c != '-') return false;
        }
    }
    return true;
}

/// An `out` length that always holds `selfSignedDer(template, out)`.
pub fn selfSignedDerLenMax(template: *const Template) usize {
    var len: usize = fixed_der_len_max;
    for (template.subject_alt_names) |san| {
        len +|= 4 +| switch (san) {
            .dns => |name| name.len,
            .ip4 => |bytes| bytes.len,
            .ip6 => |bytes| bytes.len,
        };
    }
    return len;
}

/// Encode and sign a self-signed certificate. Returns the DER
/// certificate, a prefix of `out`. On error the contents of `out`
/// are unspecified.
pub fn selfSignedDer(template: *const Template, out: []u8) Error![]u8 {
    try validate(template);
    const public = template.key_pair.public_key.toUncompressedSec1();
    var spki: [spki_p256_prefix.len + public.len]u8 = undefined;
    @memcpy(spki[0..spki_p256_prefix.len], &spki_p256_prefix);
    @memcpy(spki[spki_p256_prefix.len..], &public);

    var writer: Writer = .init(out);
    const certificate = try writer.open(tag_sequence);
    const tbs_start = writer.end;
    try writeTbs(&writer, template, &spki, &public);

    // Sign the bytes where they lie. `close` below moves them
    // unchanged. Deterministic RFC 6979 via noise = null.
    const signature = template.key_pair.sign(writer.written()[tbs_start..], null) catch
        return error.InvalidPrivateKey;
    var signature_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    const signature_der = signature.toDer(&signature_buf);

    try writer.raw(&algorithm_ecdsa_p256_sha256);
    const bits = try writer.open(tag_bit_string);
    try writer.raw(&.{0});
    try writer.raw(signature_der);
    try writer.close(bits);
    try writer.close(certificate);
    return writer.written();
}

fn validate(template: *const Template) Error!void {
    const serial = mem.trimStart(u8, template.serial, &.{0});
    if (serial.len == 0) return error.InvalidSerial;
    // A set top bit costs one more octet of sign padding.
    if (serial.len + (serial[0] >> 7) > serial_len_max) return error.InvalidSerial;

    if (template.not_before < 0) return error.InvalidValidity;
    if (template.not_after < template.not_before) return error.InvalidValidity;
    if (template.not_after > time_max) return error.InvalidValidity;

    if (!isValidCommonName(template.common_name)) return error.InvalidCommonName;
    for (template.subject_alt_names) |san| switch (san) {
        .dns => |name| if (!isValidDnsName(name)) return error.InvalidDnsName,
        .ip4, .ip6 => {},
    };
}

/// RFC 7093 §2 method 1: the leftmost 160 bits of the SHA-256 of
/// the public key.
fn keyIdentifier(public_key: []const u8) KeyIdentifier {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(public_key, &digest, .{});
    return digest[0..20].*;
}

/// RFC 5280 §4.1: `TBSCertificate`.
fn writeTbs(
    writer: *Writer,
    template: *const Template,
    spki: []const u8,
    public: []const u8,
) Error!void {
    const tbs = try writer.open(tag_sequence);
    try writer.raw(&version_v3);
    try writeSerial(writer, template.serial);
    try writer.raw(&algorithm_ecdsa_p256_sha256);
    try writeName(writer, template.common_name);
    const validity = try writer.open(tag_sequence);
    try writeTime(writer, template.not_before);
    try writeTime(writer, template.not_after);
    try writer.close(validity);
    try writeName(writer, template.common_name);
    try writer.raw(spki);
    try writeExtensions(writer, template, public);
    try writer.close(tbs);
}

fn writeSerial(writer: *Writer, serial: []const u8) Error!void {
    const magnitude = mem.trimStart(u8, serial, &.{0});
    const integer = try writer.open(tag_integer);
    if (magnitude[0] & 0x80 != 0) try writer.raw(&.{0});
    try writer.raw(magnitude);
    try writer.close(integer);
}

fn writeName(writer: *Writer, common_name: []const u8) Error!void {
    const name = try writer.open(tag_sequence);
    const rdn = try writer.open(tag_set);
    const attribute = try writer.open(tag_sequence);
    try writer.raw(&oid_common_name);
    try writer.element(tag_utf8_string, common_name);
    try writer.close(attribute);
    try writer.close(rdn);
    try writer.close(name);
}

/// RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
fn writeTime(writer: *Writer, unix_seconds: i64) Error!void {
    const instant: epoch.EpochSeconds = .{ .secs = @intCast(unix_seconds) };
    const year_day = instant.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const clock = instant.getDaySeconds();
    const utc = year_day.year < 2050;

    var text_buf: [15]u8 = undefined;
    const year_len: u3 = if (utc) 2 else 4;
    const year = if (utc) year_day.year % 100 else year_day.year;
    const text = mem.print(&text_buf, "{d:0>[6]}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        year,
        month_day.month.numeric(),
        @as(u8, month_day.day_index) + 1,
        clock.getHoursIntoDay(),
        clock.getMinutesIntoHour(),
        clock.getSecondsIntoMinute(),
        year_len,
    }) catch unreachable;
    try writer.element(if (utc) tag_utc_time else tag_generalized_time, text);
}

fn openExtension(writer: *Writer, id: ExtensionId, criticality: Criticality) Error!Extension {
    const sequence = try writer.open(tag_sequence);
    try writer.raw(&.{ 0x06, 0x03, 0x55, 0x1d, @backingInt(id) });
    switch (criticality) {
        .critical => try writer.element(tag_boolean, &.{0xff}),
        // DER omits a value equal to its DEFAULT.
        .non_critical => {},
    }
    return .{ .sequence = sequence, .value = try writer.open(tag_octet_string) };
}

fn closeExtension(writer: *Writer, extension: Extension) Error!void {
    try writer.close(extension.value);
    try writer.close(extension.sequence);
}

fn writeExtensions(writer: *Writer, template: *const Template, public: []const u8) Error!void {
    const explicit = try writer.open(tag_extensions);
    const list = try writer.open(tag_sequence);

    const constraints = try openExtension(writer, .basic_constraints, .critical);
    switch (template.kind) {
        // cA defaults to FALSE, so the SEQUENCE is empty.
        .end_entity => try writer.element(tag_sequence, ""),
        .ca => try writer.element(tag_sequence, &.{ tag_boolean, 0x01, 0xff }),
    }
    try closeExtension(writer, constraints);

    const usage = try openExtension(writer, .key_usage, .critical);
    // Named bit list: unused-bit count, then digitalSignature
    // (bit 0) and, for a CA, keyCertSign (bit 5).
    try writer.element(tag_bit_string, switch (template.kind) {
        .end_entity => &.{ 7, 0x80 },
        .ca => &.{ 2, 0x84 },
    });
    try closeExtension(writer, usage);

    if (template.server_auth) {
        const eku = try openExtension(writer, .ext_key_usage, .non_critical);
        const purposes = try writer.open(tag_sequence);
        try writer.raw(&oid_server_auth);
        try writer.close(purposes);
        try closeExtension(writer, eku);
    }
    if (template.subject_alt_names.len != 0)
        try writeSubjectAltName(writer, template.subject_alt_names);
    const ski = try openExtension(writer, .subject_key_identifier, .non_critical);
    try writer.element(tag_octet_string, &keyIdentifier(public));
    try closeExtension(writer, ski);

    try writer.close(list);
    try writer.close(explicit);
}

fn writeSubjectAltName(writer: *Writer, sans: []const San) Error!void {
    const extension = try openExtension(writer, .subject_alt_name, .non_critical);
    const list = try writer.open(tag_sequence);
    for (sans) |san| switch (san) {
        .dns => |name| try writer.element(tag_san_dns, name),
        .ip4 => |bytes| try writer.element(tag_san_ip, &bytes),
        .ip6 => |bytes| try writer.element(tag_san_ip, &bytes),
    };
    try writer.close(list);
    try closeExtension(writer, extension);
}

// ---------------------------------------------------------------------
// PEM output. sing-box (Go crypto/tls) accepts a CERTIFICATE PEM and
// a PKCS#8 "PRIVATE KEY" PEM for ECDSA keys; that pair is what the
// node generator will write next to the sing-box config.

/// PKCS#8 PrivateKeyInfo wrapping a SEC1 ECPrivateKey without the
/// optional public key: fixed P-256 prefix, then the 32-byte scalar.
const pkcs8_p256_prefix = [_]u8{
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01,
    0x04, 0x20,
};

pub fn privateKeyPkcs8Der(key_pair: KeyPair, out: []u8) Error![]u8 {
    const scalar = key_pair.secret_key.toBytes();
    if (out.len < pkcs8_p256_prefix.len + scalar.len) return error.BufferTooShort;
    @memcpy(out[0..pkcs8_p256_prefix.len], &pkcs8_p256_prefix);
    @memcpy(out[pkcs8_p256_prefix.len..][0..scalar.len], &scalar);
    return out[0 .. pkcs8_p256_prefix.len + scalar.len];
}

/// PEM-encode DER into `out`, 64-column base64. Returns the slice.
pub fn pemEncode(label: []const u8, der_bytes: []const u8, out: []u8) Error![]u8 {
    const encoder = std.base64.standard.Encoder;
    const b64_len = encoder.calcSize(der_bytes.len);
    const lines = (b64_len + 63) / 64;
    const total = "-----BEGIN ".len + label.len + "-----\n".len +
        b64_len + lines + "-----END ".len + label.len + "-----\n".len;
    if (out.len < total) return error.BufferTooShort;
    var w: std.Io.Writer = .fixed(out);
    w.print("-----BEGIN {s}-----\n", .{label}) catch unreachable;
    var b64_buf: [4096]u8 = undefined;
    if (b64_len > b64_buf.len) return error.BufferTooShort;
    const b64 = encoder.encode(&b64_buf, der_bytes);
    var i: usize = 0;
    while (i < b64.len) : (i += 64) {
        w.writeAll(b64[i..@min(i + 64, b64.len)]) catch unreachable;
        w.writeByte('\n') catch unreachable;
    }
    w.print("-----END {s}-----\n", .{label}) catch unreachable;
    return w.buffered();
}

pub fn certificatePem(der_bytes: []const u8, out: []u8) Error![]u8 {
    return pemEncode("CERTIFICATE", der_bytes, out);
}

pub fn privateKeyPem(key_pair: KeyPair, out: []u8) Error![]u8 {
    var der_buf: [128]u8 = undefined;
    const key_der = try privateKeyPkcs8Der(key_pair, &der_buf);
    return pemEncode("PRIVATE KEY", key_der, out);
}

// ---------------------------------------------------------------------
// Tests. Fixed scalar/serial/time give a deterministic certificate
// (RFC 6979 signatures), pinned by SHA-256 below as the regression
// vector; cross-checked with OpenSSL during development.

const test_scalar: [32]u8 = @splat(0x21);
/// 2026-01-01T00:00:00Z.
const test_time = 1_767_225_600;

fn testKeyPair() KeyPair {
    return KeyPair.fromSecretKey(.{ .bytes = test_scalar }) catch unreachable;
}

fn testTemplate() Template {
    return .{
        .key_pair = testKeyPair(),
        .serial = &.{ 0x01, 0x02, 0x03 },
        .not_before = test_time,
        .not_after = test_time + 200 * 86_400,
        .common_name = "gateway.icloud.com",
        .subject_alt_names = &.{.{ .dns = "gateway.icloud.com" }},
        .server_auth = true,
    };
}

test "x509: leaf verifies with std Certificate, SAN and validity" {
    var buf: [2048]u8 = undefined;
    const cert_der = try selfSignedDer(&testTemplate(), &buf);
    const cert: std.crypto.Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    try parsed.verify(parsed, test_time + 1);
    try parsed.verifyHostName("gateway.icloud.com");
    try testing.expectError(
        error.CertificateHostMismatch,
        parsed.verifyHostName("example.com"),
    );
    try testing.expectEqual(@as(u64, @intCast(test_time)), parsed.validity.not_before);
    try testing.expectEqual(
        @as(u64, @intCast(test_time + 200 * 86_400)),
        parsed.validity.not_after,
    );
    try testing.expectEqualStrings("gateway.icloud.com", parsed.commonName());
    // End-entity: basicConstraints present but empty (CA:FALSE).
    try testing.expect(mem.findPosLinear(u8, cert_der, 0, &.{ 0x55, 0x1d, 0x13 }) != null);
    try testing.expect(mem.findPosLinear(u8, cert_der, 0, &.{ 0x30, 0x00 }) != null);
}

test "x509: CA kind carries CA:TRUE and keyCertSign" {
    var template = testTemplate();
    template.kind = .ca;
    template.server_auth = false;
    var buf: [2048]u8 = undefined;
    const cert_der = try selfSignedDer(&template, &buf);
    const cert: std.crypto.Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    try parsed.verify(parsed, test_time + 1);
    // basicConstraints value SEQUENCE { BOOLEAN TRUE }.
    try testing.expect(mem.findPosLinear(
        u8,
        cert_der,
        0,
        &.{ 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff },
    ) != null);
    // keyUsage BIT STRING: 2 unused bits, digitalSignature|keyCertSign.
    try testing.expect(mem.findPosLinear(u8, cert_der, 0, &.{ 0x03, 0x02, 0x02, 0x84 }) != null);
}

test "x509: deterministic vector" {
    var buf: [2048]u8 = undefined;
    const cert_der = try selfSignedDer(&testTemplate(), &buf);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert_der, &digest, .{});
    // Pinned after OpenSSL cross-validation (see report). A change
    // here means the encoder output changed byte-for-byte.
    const expected = [_]u8{
        0xb5, 0x8b, 0x8f, 0xa4, 0x51, 0xee, 0xdb, 0xbe,
        0x06, 0x1c, 0x13, 0x57, 0x1b, 0xf3, 0x05, 0x6c,
        0xcb, 0xae, 0xba, 0x9f, 0x81, 0x21, 0x34, 0xa7,
        0x33, 0xac, 0x99, 0x5d, 0xa2, 0x0a, 0xcc, 0x5f,
    };
    if (!mem.eql(u8, &digest, &expected)) {
        std.debug.print("x509 vector sha256: {x} len {d}\n", .{ digest, cert_der.len });
        return error.VectorNotPinned;
    }
}

test "x509: validation rejects bad inputs" {
    var buf: [2048]u8 = undefined;
    var template = testTemplate();
    template.serial = &.{0};
    try testing.expectError(error.InvalidSerial, selfSignedDer(&template, &buf));
    template = testTemplate();
    template.not_after = template.not_before - 1;
    try testing.expectError(error.InvalidValidity, selfSignedDer(&template, &buf));
    template = testTemplate();
    template.common_name = "";
    try testing.expectError(error.InvalidCommonName, selfSignedDer(&template, &buf));
    template = testTemplate();
    template.subject_alt_names = &.{.{ .dns = "-bad-.example" }};
    try testing.expectError(error.InvalidDnsName, selfSignedDer(&template, &buf));
    template = testTemplate();
    try testing.expectError(error.BufferTooShort, selfSignedDer(&template, buf[0..64]));
}

test "x509: PEM shapes" {
    var buf: [2048]u8 = undefined;
    const cert_der = try selfSignedDer(&testTemplate(), &buf);
    var pem_buf: [4096]u8 = undefined;
    const cert_pem = try certificatePem(cert_der, &pem_buf);
    try testing.expect(mem.startsWith(u8, cert_pem, "-----BEGIN CERTIFICATE-----\n"));
    try testing.expect(mem.endsWith(u8, cert_pem, "-----END CERTIFICATE-----\n"));

    var key_buf: [1024]u8 = undefined;
    const key_pem = try privateKeyPem(testKeyPair(), &key_buf);
    try testing.expect(mem.startsWith(u8, key_pem, "-----BEGIN PRIVATE KEY-----\n"));
    try testing.expect(mem.endsWith(u8, key_pem, "-----END PRIVATE KEY-----\n"));

    // PKCS#8 DER round-trips the scalar at the fixed offset.
    var der_buf: [128]u8 = undefined;
    const key_der = try privateKeyPkcs8Der(testKeyPair(), &der_buf);
    try testing.expectEqualSlices(u8, &test_scalar, key_der[key_der.len - 32 ..]);
}
