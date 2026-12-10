use std::collections::HashMap;

/// Perm is the permission an API route requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Perm {
    None = 0,
    /// Public routes are served without a session (sign-in, health, ready).
    Public = 1,
    /// Authenticated routes need a valid session.
    Authenticated = 2,
}

impl Perm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Perm::None => "none",
            Perm::Public => "public",
            Perm::Authenticated => "authenticated",
        }
    }
}

/// Registry mapping route pattern strings (`"GET /api/health"`) to their `Perm`.
#[derive(Debug, Default, Clone)]
pub struct RoutePerms {
    perms: HashMap<String, Perm>,
}

impl RoutePerms {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, pattern: impl Into<String>, perm: Perm) {
        let pattern = pattern.into();
        assert_ne!(
            perm,
            Perm::None,
            "server: route {pattern} registered without a permission"
        );
        self.perms.insert(pattern, perm);
    }

    pub fn get(&self, pattern: &str) -> Perm {
        self.perms.get(pattern).copied().unwrap_or(Perm::None)
    }

    pub fn len(&self) -> usize {
        self.perms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.perms.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_perms_register_and_lookup() {
        let mut rp = RoutePerms::new();
        assert!(rp.is_empty());
        rp.register("GET /api/health", Perm::Public);
        rp.register("GET /api/tasks", Perm::Authenticated);
        assert_eq!(rp.len(), 2);
        assert_eq!(rp.get("GET /api/health"), Perm::Public);
        assert_eq!(rp.get("GET /api/tasks"), Perm::Authenticated);
        assert_eq!(rp.get("GET /api/missing"), Perm::None);
        assert_eq!(Perm::None.as_str(), "none");
        assert_eq!(Perm::Public.as_str(), "public");
        assert_eq!(Perm::Authenticated.as_str(), "authenticated");
    }

    #[test]
    #[should_panic(expected = "registered without a permission")]
    fn route_perms_panics_on_none() {
        let mut rp = RoutePerms::new();
        rp.register("GET /api/bad", Perm::None);
    }
}
