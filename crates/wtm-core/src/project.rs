//! Canonical public project identity, shared by desktop links and update checks.
pub const HOMEPAGE: &str = "https://github.com/bellja96/housecat-taskman";
pub const REPOSITORY: &str = "https://github.com/bellja96/housecat-taskman";
pub const ORGANIZATION_URL: &str = "https://github.com/bellja96";
pub const MAINTAINER: &str = "Housecat";
pub const LOCATION: &str = "";
pub const PUBLIC_REPOSITORY: &str = REPOSITORY;
pub const LATEST_RELEASE: &str = "https://github.com/bellja96/housecat-taskman/releases/latest";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/bellja96/housecat-taskman/releases/latest";

/// Repository identity for update discovery (0 disables upstream Housecat TaskMan checks).
pub const REPOSITORY_ID: u64 = 0;
pub const UPDATE_API: &str = LATEST_RELEASE_API;
pub const UPDATE_PAGE: &str = LATEST_RELEASE;
