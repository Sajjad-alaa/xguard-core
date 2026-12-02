//! Planner tests. Live tests against a real server are in `tests/integration/directory.rs`.

use std::collections::BTreeSet;

use super::{
    config::{Authority, DirectoryConfig, test_config},
    model::{DirectoryGroup, DirectorySnapshot, DirectoryUser},
    plan::{LocalUser, Membership, StatusChange, SyncPlan},
};

/// The planner, with the local group named `admin` as the XGuard admin group.
fn plan(
    config: &DirectoryConfig,
    local_users: &[LocalUser],
    local_groups: &BTreeSet<String>,
    remote: &DirectorySnapshot,
) -> SyncPlan {
    let admin_groups: BTreeSet<String> = local_groups
        .iter()
        .filter(|g| g.eq_ignore_ascii_case("admin"))
        .cloned()
        .collect();
    super::plan::plan(config, local_users, local_groups, &admin_groups, remote)
}

fn local(id: i64, name: &str, groups: &[&str]) -> LocalUser {
    LocalUser {
        id,
        username: name.into(),
        first_name: "First".into(),
        last_name: name.into(),
        email: format!("{name}@example.org"),
        phone: None,
        is_active: true,
        is_admin: false,
        from_directory: true,
        enrolled_or_from_directory: true,
        rdn: Some(name.into()),
        path: Some("ou=users,dc=example,dc=org".into()),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
    }
}

fn remote(name: &str) -> DirectoryUser {
    DirectoryUser {
        dn: format!("uid={name},ou=users,dc=example,dc=org"),
        username: name.into(),
        rdn: name.into(),
        path: "ou=users,dc=example,dc=org".into(),
        first_name: "First".into(),
        last_name: name.into(),
        email: format!("{name}@example.org"),
        phone: None,
        disabled: Some(false),
        account_control: None,
        member_of: BTreeSet::new(),
    }
}

fn group(name: &str, members: &[&str]) -> DirectoryGroup {
    DirectoryGroup {
        dn: format!("cn={name},ou=groups,dc=example,dc=org"),
        name: name.into(),
        members: members
            .iter()
            .map(|m| format!("uid={m},ou=users,dc=example,dc=org"))
            .collect(),
    }
}

fn names(groups: &[&str]) -> BTreeSet<String> {
    groups.iter().map(|g| (*g).to_owned()).collect()
}

fn membership(group: &str, username: &str) -> Membership {
    Membership {
        group: group.into(),
        username: username.into(),
    }
}

#[test]
fn in_sync_means_nothing_to_do() {
    let config = test_config();
    let snapshot = DirectorySnapshot {
        users: vec![remote("alice")],
        groups: vec![group("ops", &["alice"])],
    };
    // Usernames match regardless of case.
    let mut alice = local(1, "Alice", &["ops"]);
    alice.last_name = "alice".into();
    alice.email = "alice@example.org".into();
    let result = plan(&config, &[alice], &names(&["ops"]), &snapshot);
    assert!(result.is_empty(), "{result:?}");
}

#[test]
fn directory_authority_pulls_changes() {
    let mut config = test_config();
    config.sync_account_status = true;
    let mut changed = remote("alice");
    changed.email = "new@example.org".into();
    changed.disabled = Some(true);
    let snapshot = DirectorySnapshot {
        users: vec![changed, remote("bob")],
        groups: vec![group("ops", &["bob"]), group("dev", &[])],
    };
    let mut local_only = local(3, "carol", &[]);
    local_only.from_directory = true;
    let mut created_here = local(4, "dave", &[]);
    created_here.from_directory = false;
    let result = plan(
        &config,
        &[
            local(1, "alice", &["dev", "admin"]),
            local_only,
            created_here,
        ],
        &names(&["dev", "admin"]),
        &snapshot,
    );
    assert_eq!(result.create_local, ["bob"]);
    assert_eq!(result.update_local, ["alice"]);
    assert_eq!(result.delete_local, ["carol"]);
    assert_eq!(
        result.local_status,
        [StatusChange {
            username: "alice".into(),
            active: false
        }]
    );
    assert_eq!(result.create_local_groups, ["ops"]);
    assert_eq!(result.add_local_members, [membership("ops", "bob")]);
    // `dev` exists in the directory and alice is not in it there; `admin` does not exist there
    // and keeps its members.
    assert_eq!(result.remove_local_members, [membership("dev", "alice")]);
    assert!(result.skipped.iter().any(|s| s.starts_with("dave")));
    assert!(result.create_remote.is_empty() && result.delete_remote.is_empty());
}

#[test]
fn xguard_authority_pushes_changes() {
    let mut config = test_config();
    config.authority = Authority::XGuard;
    config.sync_account_status = true;
    let mut changed = local(1, "alice", &["ops"]);
    changed.last_name = "Smith".into();
    changed.is_active = false;
    let mut service = remote("svc");
    service.dn = config.bind_dn.clone();
    let snapshot = DirectorySnapshot {
        users: vec![remote("alice"), remote("eve"), service],
        groups: vec![group("dev", &["alice"])],
    };
    let result = plan(
        &config,
        &[changed, local(2, "bob", &["ops"])],
        &names(&["ops", "dev"]),
        &snapshot,
    );
    assert_eq!(result.create_remote, ["bob"]);
    assert_eq!(result.update_remote, ["alice"]);
    assert_eq!(result.delete_remote, ["eve"]);
    assert_eq!(
        result.remote_status,
        [StatusChange {
            username: "alice".into(),
            active: false
        }]
    );
    assert_eq!(result.create_remote_groups, ["ops"]);
    assert_eq!(
        result.add_remote_members,
        [membership("ops", "alice"), membership("ops", "bob")]
    );
    assert_eq!(result.remove_remote_members, [membership("dev", "alice")]);
    // The account XGuard binds with is never deleted.
    assert!(result.skipped.iter().any(|s| s.starts_with("svc")));
    assert!(result.create_local.is_empty() && result.delete_local.is_empty());
}

#[test]
fn admins_are_protected() {
    let mut config = test_config();
    config.sync_account_status = true;
    let mut admin = local(1, "root", &["admin"]);
    admin.is_admin = true;
    let mut disabled_admin = local(2, "boss", &["admin"]);
    disabled_admin.is_admin = true;
    let mut boss = remote("boss");
    boss.disabled = Some(true);
    let snapshot = DirectorySnapshot {
        users: vec![boss],
        groups: vec![],
    };
    let result = plan(
        &config,
        &[admin, disabled_admin],
        &names(&["admin"]),
        &snapshot,
    );
    assert!(result.delete_local.is_empty());
    assert!(result.local_status.is_empty());
    assert_eq!(result.skipped.len(), 2, "{:?}", result.skipped);
}

#[test]
fn sync_groups_limit_scope() {
    let mut config = test_config();
    config.sync_groups = vec!["VPN".into()];
    let snapshot = DirectorySnapshot {
        users: vec![remote("alice"), remote("bob")],
        groups: vec![group("vpn", &["alice"])],
    };
    // bob left the sync group in the directory: he loses it in XGuard but keeps his account.
    let result = plan(
        &config,
        &[local(2, "bob", &["vpn"])],
        &names(&["vpn"]),
        &snapshot,
    );
    assert_eq!(result.create_local, ["alice"]);
    assert!(result.delete_local.is_empty());
    assert_eq!(result.remove_local_members, [membership("vpn", "bob")]);
}

#[test]
fn username_clashes_are_reported() {
    let config = test_config();
    let mut pending = local(1, "alice", &[]);
    pending.enrolled_or_from_directory = false;
    let snapshot = DirectorySnapshot {
        users: vec![remote("alice")],
        groups: vec![],
    };
    let result = plan(&config, &[pending], &BTreeSet::new(), &snapshot);
    assert!(result.create_local.is_empty());
    assert!(result.skipped.iter().any(|s| s.starts_with("alice")));
}

#[test]
fn mass_deletion_needs_confirmation() {
    let mut config = test_config();
    config.authority = Authority::XGuard;
    let users: Vec<DirectoryUser> = (0..10).map(|i| remote(&format!("u{i}"))).collect();
    let snapshot = DirectorySnapshot {
        users,
        groups: vec![],
    };
    let result = plan(&config, &[], &BTreeSet::new(), &snapshot);
    assert_eq!(result.delete_remote.len(), 10);
    assert!(result.check_deletions(false).is_err());
    assert!(result.check_deletions(true).is_ok());

    let few = DirectorySnapshot {
        users: (0..3).map(|i| remote(&format!("u{i}"))).collect(),
        groups: vec![],
    };
    assert!(
        plan(&config, &[], &BTreeSet::new(), &few)
            .check_deletions(false)
            .is_ok()
    );
}

#[test]
fn local_accounts_and_admins_are_never_auto_linked() {
    let config = test_config();
    let mut local_user = local(1, "alice", &["ops"]);
    local_user.from_directory = false;
    local_user.path = None;
    let mut local_admin = local(2, "admin", &["admin"]);
    local_admin.from_directory = false;
    local_admin.is_admin = true;
    local_admin.path = None;
    let mut ldap_admin = local(3, "boss", &["admin"]);
    ldap_admin.from_directory = true;
    ldap_admin.is_admin = true;

    let mut remote_alice = remote("alice");
    remote_alice.email = "attacker-alice@evil.example".into();
    let mut remote_admin = remote("admin");
    remote_admin.email = "attacker-admin@evil.example".into();
    let mut remote_boss = remote("boss");
    remote_boss.email = "attacker-boss@evil.example".into();

    let snapshot = DirectorySnapshot {
        users: vec![remote_alice, remote_admin, remote_boss],
        groups: vec![group("ops", &["alice", "admin", "boss"])],
    };

    let result = plan(
        &config,
        &[local_user, local_admin, ldap_admin],
        &names(&["ops", "admin"]),
        &snapshot,
    );
    assert!(result.update_local.is_empty(), "{:?}", result.update_local);
    assert!(
        result.record_location.is_empty(),
        "{:?}",
        result.record_location
    );
    assert!(result.local_status.is_empty());
    assert!(result.add_local_members.is_empty());
    assert!(result.skipped.iter().any(|s| s.starts_with("alice:")));
    assert!(result.skipped.iter().any(|s| s.starts_with("admin:")));
    assert!(result.skipped.iter().any(|s| s.starts_with("boss:")));
}

#[test]
fn xguard_authority_skips_unlinked_remote_name_clash() {
    let mut config = test_config();
    config.authority = Authority::XGuard;
    let mut unlinked = local(1, "alice", &["ops"]);
    unlinked.from_directory = false;
    unlinked.path = None;
    let mut pushed = local(2, "bob", &["ops"]);
    pushed.from_directory = false;
    pushed.path = Some("ou=users,dc=example,dc=org".into());
    pushed.last_name = "Changed".into();

    let snapshot = DirectorySnapshot {
        users: vec![remote("alice"), remote("bob")],
        groups: vec![group("ops", &["alice", "bob"])],
    };
    let result = plan(&config, &[unlinked, pushed], &names(&["ops"]), &snapshot);
    assert_eq!(result.update_remote, ["bob"]);
    assert!(result.skipped.iter().any(|s| s.starts_with("alice:")));
}

/// Attack: a directory group named like XGuard's admin group, with an ordinary directory user
/// in it. A directory-authority sync must not make that user an XGuard admin.
#[test]
fn directory_sync_never_grants_admin() {
    let config = test_config();
    let eve = local(1, "eve", &["ops"]);
    let mut remote_eve = remote("eve");
    remote_eve.member_of.clear();
    let snapshot = DirectorySnapshot {
        users: vec![remote_eve],
        groups: vec![group("ops", &["eve"]), group("Admin", &["eve"])],
    };
    let result = plan(&config, &[eve], &names(&["ops", "admin"]), &snapshot);
    assert!(
        result
            .add_local_members
            .iter()
            .all(|m| !m.group.eq_ignore_ascii_case("admin")),
        "{:?}",
        result.add_local_members
    );
    assert!(result.create_local_groups.is_empty());
    assert!(result.skipped.iter().any(|s| s.starts_with("eve:")));

    // A new directory user in the admin group is created without admin rights.
    let snapshot = DirectorySnapshot {
        users: vec![remote("mallory")],
        groups: vec![group("admin", &["mallory"])],
    };
    let result = plan(&config, &[], &names(&["admin"]), &snapshot);
    assert_eq!(result.create_local, ["mallory"]);
    assert!(result.add_local_members.is_empty());
}

/// Admin group membership is not pushed or pulled out of the directory either.
#[test]
fn xguard_sync_never_changes_admin_group_membership() {
    let mut config = test_config();
    config.authority = Authority::XGuard;
    let bob = local(1, "bob", &["ops"]);
    let snapshot = DirectorySnapshot {
        users: vec![remote("bob")],
        groups: vec![group("ops", &["bob"]), group("admin", &["bob"])],
    };
    let result = plan(&config, &[bob], &names(&["ops", "admin"]), &snapshot);
    assert!(result.remove_remote_members.is_empty());
    assert!(result.add_remote_members.is_empty());
}

/// Attack: XGuard created `bob` in one OU; an unrelated `bob` lives in another. The XGuard
/// account is linked only to the entry it created.
#[test]
fn xguard_created_account_is_linked_only_to_its_own_entry() {
    let mut config = test_config();
    config.authority = Authority::XGuard;
    let mut pushed = local(1, "bob", &["ops"]);
    pushed.from_directory = false;
    pushed.path = Some("ou=xguard,dc=example,dc=org".into());
    pushed.last_name = "Changed".into();
    let snapshot = DirectorySnapshot {
        users: vec![remote("bob")],
        groups: vec![group("ops", &["bob"])],
    };
    let result = plan(&config, &[pushed.clone()], &names(&["ops"]), &snapshot);
    assert!(
        result.update_remote.is_empty(),
        "{:?}",
        result.update_remote
    );
    assert!(result.skipped.iter().any(|s| s.starts_with("bob:")));

    // The same entry, spelled with other case and spacing, is still linked.
    pushed.path = Some("OU=users, DC=example,dc=org".into());
    let result = plan(&config, &[pushed], &names(&["ops"]), &snapshot);
    assert_eq!(result.update_remote, ["bob"]);
}

mod password_push {
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::net::TcpListener;
    use url::Url;
    use xguard_common::db::{
        models::{User, group::Group, settings::initialize_current_settings},
        setup_pool,
    };

    use super::{remote, test_config};
    use crate::directory::{
        DirectoryConfig,
        login::{LoginOutcome, authenticate_with},
        push::{PasswordTarget, password_target, set_password_with},
    };

    /// A "directory server" that counts connections and hangs up at once.
    async fn counting_server() -> (DirectoryConfig, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(socket);
            }
        });
        let mut config = test_config();
        config.url = Url::parse(&format!("ldap://{addr}")).unwrap();
        (config, count)
    }

    #[test]
    fn password_target_rules() {
        let mut oidc = User::new("cfo", None, "Officer", "Chief", "cfo@example.org", None);
        oidc.openid_sub = Some("issuer|sub".into());
        assert_eq!(password_target(&oidc, false), PasswordTarget::None);

        let mut ldap = oidc.clone();
        ldap.from_ldap = true;
        assert_eq!(
            password_target(&ldap, false),
            PasswordTarget::DirectoryAccount
        );
        assert_eq!(password_target(&ldap, true), PasswordTarget::None);

        let mut created = oidc.clone();
        created.ldap_rdn = Some("cfo".into());
        created.ldap_user_path = Some("ou=xguard,dc=example,dc=org".into());
        let target = password_target(&created, false);
        assert!(matches!(target, PasswordTarget::CreatedByXGuard { .. }));
        // The real `cfo` lives elsewhere: not this account's entry.
        assert!(!target.accepts(&remote("cfo")));
        let mut own = remote("cfo");
        own.path = "OU=XGuard, dc=example,dc=org".into();
        assert!(target.accepts(&own));
        let mut other_rdn = own.clone();
        other_rdn.rdn = "cfo2".into();
        assert!(!target.accepts(&other_rdn));
        assert_eq!(password_target(&created, true), PasswordTarget::None);
    }

    /// Attack: OpenID sign-in created a local `cfo`, who then resets "their" password. The
    /// password must not reach the directory at all, let alone the real `cfo` entry.
    #[sqlx::test]
    async fn unlinked_account_password_is_never_sent(_: PgPoolOptions, options: PgConnectOptions) {
        let pool = setup_pool(options).await;
        initialize_current_settings(&pool).await.unwrap();
        let mut user = User::new(
            "cfo",
            Some("Local123!"),
            "Officer",
            "Chief",
            "cfo@example.org",
            None,
        );
        user.openid_sub = Some("https://idp.example|cfo".into());
        let user = user.save(&pool).await.unwrap();
        let (config, connections) = counting_server().await;

        set_password_with(&pool, config.clone(), &user, "Attacker123!")
            .await
            .expect("an unlinked account is skipped, not an error");
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        // Directory sign-in is refused before the password is sent, too.
        let outcome = authenticate_with(&pool, config, "cfo", "Local123!", Some(&user))
            .await
            .unwrap();
        assert!(matches!(outcome, LoginOutcome::Rejected));
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    /// Attack: a local admin who came from the directory changes their password. Admin
    /// passwords are never written to the directory.
    #[sqlx::test]
    async fn admin_password_is_never_sent(_: PgPoolOptions, options: PgConnectOptions) {
        let pool = setup_pool(options).await;
        initialize_current_settings(&pool).await.unwrap();
        let mut user = User::new(
            "boss",
            Some("Local123!"),
            "Boss",
            "The",
            "boss@example.org",
            None,
        );
        user.from_ldap = true;
        let user = user.save(&pool).await.unwrap();
        let admin = Group::find_by_name(&pool, "admin").await.unwrap().unwrap();
        assert!(admin.is_admin);
        user.add_to_group(&pool, &admin).await.unwrap();
        let (config, connections) = counting_server().await;

        set_password_with(&pool, config, &user, "Attacker123!")
            .await
            .unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    /// A linked account still reaches the directory (the server here just hangs up).
    #[sqlx::test]
    async fn linked_account_password_is_sent(_: PgPoolOptions, options: PgConnectOptions) {
        let pool = setup_pool(options).await;
        initialize_current_settings(&pool).await.unwrap();
        let mut user = User::new("dir", None, "User", "Dir", "dir@example.org", None);
        user.from_ldap = true;
        let user = user.save(&pool).await.unwrap();
        let (config, connections) = counting_server().await;
        assert!(
            set_password_with(&pool, config, &user, "New123!")
                .await
                .is_err()
        );
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }
}
