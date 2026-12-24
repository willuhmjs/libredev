//! Organization-scoped custom roles built on the existing RBAC tables.
//!
//! This module owns the custom-role wire types, SQL, delegation policy, and
//! HTTP handlers. It does not alter the authorization engine's precedence or
//! implement SCIM/service-account behavior.

pub(crate) mod handlers;
pub(crate) mod model;
pub(crate) mod policy;
pub(crate) mod store;
