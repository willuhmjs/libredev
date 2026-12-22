//! Unique local addressing for the mesh.
//!
//! Allocation model (decision C07, binding): the mesh aggregates under the
//! block `fd6c:6962:7264::/48` ("librd" bytes), but each node is allocated
//! exactly one `/64` inside the block, not a `/48`-split slice as earlier
//! revisions claimed. Layout of a node's address:
//!
//! ```text
//! | fd6c:6962:7264 | subnet id (16 bits) | interface id (64 bits) |
//! |   block /48    | fold of UUID low 64 | UUID low 64 verbatim   |
//! ```
//!
//! The node's /128 is `block + subnet + interface` and the node's /64 is
//! `block + subnet + ::`. Both are pure functions of the node id, so no
//! address-allocation state exists anywhere (same posture as the pre-C07
//! scheme it replaces).
//!
//! Collision analysis (full version: `libredev-specs/ula64-collision-
//! analysis.md`): the 16-bit subnet space means two RFC 9562 random node ids
//! share a /64 with probability 2^-16 per pair (the fold of the UUID low 64
//! is exactly uniform because the trailing 16 bits are fully random and
//! independent of the rest). The interface id keeps /128s distinct with
//! collision probability at most 2^-62 per pair, so even when two nodes land
//! in the same subnet their single v1 addresses stay routable as /128s; a
//! /64 collision only matters if nodes ever claim multiple addresses inside
//! their subnet.
//!
//! The derivation must remain stable across releases; changing the fold
//! renumbers every cached peer address. [`legacy_ula_from_uuid`] documents
//! the pre-C07 form used to migrate stale wire values during rolling
//! upgrades.

use std::net::Ipv6Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

/// First six octets of the mesh ULA block, ASCII "librd" prefixed by `fd`.
pub const ULA_OCTETS: [u8; 6] = [0xfd, 0x6c, 0x69, 0x62, 0x72, 0x64];
/// Prefix length of the aggregate mesh block. Per-node allocation is one
/// /64 ([`NODE_PREFIX_LEN`]) inside this block (C07); never describe a
/// single node with this constant.
pub const ULA_PREFIX_LEN: u8 = 48;
/// Prefix length allocated to one node (C07: one /64 per node).
pub const NODE_PREFIX_LEN: u8 = 64;
/// A node's address itself is advertised as a /128.
pub const MESH_ADDR_PREFIX_LEN: u8 = 128;

/// An IPv6 mesh address with its required /128 prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MeshAddr(Ipv6Addr);

impl MeshAddr {
    #[must_use]
    pub fn from_uuid(id: Uuid) -> Self {
        Self(derive_ula(id))
    }

    pub fn from_ipv6(addr: Ipv6Addr) -> Result<Self> {
        if is_mesh_ula(addr) {
            Ok(Self(addr))
        } else {
            Err(Error::Addressing(format!("{addr} is outside the mesh ULA")))
        }
    }

    #[must_use]
    pub fn ipv6(self) -> Ipv6Addr {
        self.0
    }

    #[must_use]
    pub fn octets(self) -> [u8; 16] {
        self.0.octets()
    }

    /// The node's own /128, not its subnet. [`ula64_from_uuid`] derives the
    /// /64 the node owns (C07).
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        MESH_ADDR_PREFIX_LEN
    }

    #[must_use]
    pub fn to_ip_string(self) -> String {
        self.0.to_string()
    }
}

impl From<Uuid> for MeshAddr {
    fn from(id: Uuid) -> Self {
        Self::from_uuid(id)
    }
}

impl From<MeshAddr> for Ipv6Addr {
    fn from(addr: MeshAddr) -> Self {
        addr.0
    }
}

impl std::fmt::Display for MeshAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.0, MESH_ADDR_PREFIX_LEN)
    }
}

impl FromStr for MeshAddr {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let address = value
            .strip_suffix("/128")
            .unwrap_or(value)
            .parse::<Ipv6Addr>()
            .map_err(|e| Error::Addressing(format!("invalid address {value}: {e}")))?;
        Self::from_ipv6(address)
    }
}

#[must_use]
pub fn ula_base() -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&ULA_OCTETS);
    Ipv6Addr::from(octets)
}

/// The node's 16-bit subnet id inside the mesh block: the XOR fold of the
/// four 16-bit words of the UUID's low 64 bits (C07: node bits come from the
/// UUID low 64). Folding the whole low 64 keeps every subnet bit uniform
/// regardless of UUID version or variant fields, at the cost of a 2^-16
/// per-pair /64 collision rate analysed in the module docs.
#[must_use]
pub const fn node_subnet_id(id: Uuid) -> u16 {
    let uuid = id.as_bytes();
    let mut fold = 0u16;
    let mut i = 8;
    while i < 16 {
        fold ^= u16::from_be_bytes([uuid[i], uuid[i + 1]]);
        i += 2;
    }
    fold
}

/// Derive a deterministic /128 from a UUID: the node's own /64 (subnet bits
/// from [`node_subnet_id`]) carrying the UUID's low 64 bits as interface id.
#[must_use]
pub fn mesh_addr_from_uuid(id: Uuid) -> MeshAddr {
    MeshAddr::from_uuid(id)
}

#[must_use]
pub fn ula_from_uuid(id: Uuid) -> Ipv6Addr {
    derive_ula(id)
}

/// Base address of the node's /64 (interface bits zero); the prefix length
/// is [`NODE_PREFIX_LEN`]. The node's /128 from [`ula_from_uuid`] always
/// falls inside this subnet.
#[must_use]
pub fn ula64_from_uuid(id: Uuid) -> Ipv6Addr {
    let mut octets = derive_ula(id).octets();
    octets[8..].fill(0);
    Ipv6Addr::from(octets)
}

fn derive_ula(id: Uuid) -> Ipv6Addr {
    let uuid = id.as_bytes();
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&ULA_OCTETS);
    octets[6..8].copy_from_slice(&node_subnet_id(id).to_be_bytes());
    octets[8..].copy_from_slice(&uuid[8..]);
    Ipv6Addr::from(octets)
}

/// Pre-C07 derivation: block prefix, zero subnet bits, UUID low 64 as
/// interface id. Only exists so rolling upgrades can recognise stale wire
/// values; never assign addresses from it.
#[must_use]
pub fn legacy_ula_from_uuid(id: Uuid) -> Ipv6Addr {
    let uuid = id.as_bytes();
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&ULA_OCTETS);
    octets[8..].copy_from_slice(&uuid[8..]);
    Ipv6Addr::from(octets)
}

/// True when `addr` is the pre-C07 (zero subnet bits) address of `id`, i.e.
/// a stale value callers should replace with the current derivation. Nodes
/// whose subnet id folds to zero are fixed points: both forms coincide and
/// normalisation is a no-op.
#[must_use]
pub fn is_legacy_mesh_addr(addr: Ipv6Addr, id: Uuid) -> bool {
    is_mesh_ula(addr) && addr == legacy_ula_from_uuid(id)
}

#[must_use]
pub fn is_mesh_ula(addr: Ipv6Addr) -> bool {
    addr.octets()[..6] == ULA_OCTETS
}

/// Extract the interface id (UUID low 64) from a mesh address. The subnet
/// fold above it is redundant for the reverse lookup, so the address stays
/// resolvable whether or not the caller knows the node's subnet id.
#[must_use]
pub fn low_bits(addr: Ipv6Addr) -> Option<u64> {
    if !is_mesh_ula(addr) {
        return None;
    }
    let octets: [u8; 8] = addr.octets()[8..].try_into().expect("8 octets");
    Some(u64::from_be_bytes(octets))
}

/// Parse an address with an optional /128 suffix and validate its mesh prefix.
pub fn parse_ula(value: &str) -> Result<Ipv6Addr> {
    Ok(MeshAddr::from_str(value)?.ipv6())
}
