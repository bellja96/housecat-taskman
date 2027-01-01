//! Canonical public project identity, shared by desktop links and update checks.
pub const HOMEPAGE: &str = "https://github.com/housecatkai/housecat-taskman";
pub const REPOSITORY: &str = "https://github.com/housecatkai/housecat-taskman";
pub const ORGANIZATION_URL: &str = "https://github.com/housecatkai";
pub const MAINTAINER: &str = "Housecat";
pub const LOCATION: &str = "";
pub const PUBLIC_REPOSITORY: &str = REPOSITORY;
pub const LATEST_RELEASE: &str = "https://github.com/housecatkai/housecat-taskman/releases/latest";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/housecatkai/housecat-taskman/releases/latest";

/// Immutable GitHub repository ID for `housecat-taskman` (`1495249554`), used
/// as a seamless fallback while a GitHub account rename propagates.
pub const REPOSITORY_ID: u64 = 1495249554;
pub const REPOSITORY_ID_RELEASE_API: &str =
    "https://api.github.com/repositories/1495249554/releases/latest";
pub const UPDATE_API: &str = LATEST_RELEASE_API;
pub const UPDATE_PAGE: &str = LATEST_RELEASE;
