//! Mozilla CCADB TLS trust anchors for Zig.
//!
//! This package embeds the Mozilla-trusted TLS root certificates, including
//! the Mozilla-applied name constraints that are not encoded in the
//! certificates themselves. It is the Zig counterpart of Rust's
//! `webpki-roots`/`webpki-root-certs` data, with full DER certificates so it
//! can feed both Zig's `std.crypto.Certificate.Bundle` and Vail's X.509
//! verifier.
//!
//! The data is generated from
//! `https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV`.
//! Regenerate with `python3 tools/generate_roots.py`.
//!
//! Deployment note: a compiled-in root set only improves as fast as the
//! application is rebuilt and redeployed. Applications that cannot ship
//! updates promptly should prefer the platform certificate verifier.

const std = @import("std");
const data = @import("data.zig");

pub const Anchor = data.Anchor;
pub const tls_server_anchors = data.tls_server_anchors;
pub const source_url = data.source_url;
pub const as_of = data.as_of;
pub const source_sha256 = data.source_sha256;

/// Return the anchor with the given SHA-256 fingerprint, if present.
pub fn find(sha256: [32]u8) ?*const Anchor {
    for (&tls_server_anchors) |*anchor| {
        if (std.mem.eql(u8, &anchor.sha256, &sha256)) return anchor;
    }
    return null;
}

/// Number of TLS server trust anchors in this snapshot.
pub fn count() usize {
    return tls_server_anchors.len;
}

test "snapshot is non-empty and internally consistent" {
    try std.testing.expect(tls_server_anchors.len > 0);
    try std.testing.expectEqual(tls_server_anchors.len, count());

    var fingerprints: [tls_server_anchors.len][32]u8 = undefined;
    var constrained: usize = 0;
    for (tls_server_anchors, 0..) |anchor, index| {
        try std.testing.expect(anchor.label.len != 0);
        try std.testing.expect(anchor.der.len != 0);
        try std.testing.expectEqual(@as(u8, 0x30), anchor.der[0]);
        try std.testing.expectEqual(@as(u8, 0x30), anchor.subject[0]);
        try std.testing.expectEqual(@as(u8, 0x30), anchor.spki[0]);

        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(anchor.der, &digest, .{});
        try std.testing.expectEqualSlices(u8, &anchor.sha256, &digest);

        for (fingerprints[0..index]) |prior| {
            try std.testing.expect(!std.mem.eql(u8, &prior, &anchor.sha256));
        }
        fingerprints[index] = anchor.sha256;

        if (anchor.name_constraints) |constraints| {
            constrained += 1;
            try std.testing.expectEqual(@as(u8, 0x30), constraints[0]);
        }
    }
    // Mozilla currently applies one external DNS constraint.
    try std.testing.expectEqual(@as(usize, 1), constrained);
}

test "find returns the matching anchor" {
    const first = &tls_server_anchors[0];
    try std.testing.expect(find(first.sha256) == first);
    var missing: [32]u8 = @splat(0);
    try std.testing.expect(find(missing) == null);
    missing[0] = 1;
    try std.testing.expect(find(missing) == null);
}
