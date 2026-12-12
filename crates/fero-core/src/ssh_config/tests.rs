// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
//
// Most of these come from FeroSSH's ssh_config tests (c99f390).

use super::*;
use crate::config::ProfileList;

#[test]
fn session_type() {
    let cfg = resolve(
        "Host t\n  SessionType none\nHost *\n  SessionType default\n",
        "t",
    );
    assert_eq!(cfg.session_type, Some(SessionType::None));
    let cfg = resolve("Host *\n  SessionType subsystem\n", "x");
    assert_eq!(cfg.session_type, Some(SessionType::Subsystem));
    let cfg = resolve("Host *\n  SessionType bogus\n", "x");
    assert_eq!(cfg.session_type, None);
}

const CONFIG: &str = r#"
User global
# routers
Host core-* !core-lab
    HostName %h.net.example
    Port 2222
    IdentityFile ~/.ssh/net_ed25519

Host web
    hostname=10.1.2.3
    User "deploy"
    IdentityFile "C:\Users\me\keys\web key"

Match host other
    User nobody

Host *
    Port 22
    IdentityFile ~/.ssh/id_ed25519
"#;

#[test]
fn first_value_wins_and_identities_accumulate() {
    let c = resolve(CONFIG, "core-1");
    assert_eq!(c.hostname.as_deref(), Some("%h.net.example"));
    assert_eq!(c.user.as_deref(), Some("global"));
    assert_eq!(c.port, Some(2222));
    assert_eq!(
        c.identity_files,
        vec!["~/.ssh/net_ed25519", "~/.ssh/id_ed25519"]
    );
}

#[test]
fn proxy_jump_and_proxy_command_whichever_comes_first() {
    let text = "\
Host inner
    ProxyJump admin@bastion:2222,ssh://edge
Host inner
    ProxyCommand nc %h %p
Host piped
    ProxyCommand nc -X connect -x proxy:3128 %h %p
    ProxyJump bastion
Host direct
    ProxyJump none
Host *
    ProxyJump bastion
Host bad
    ProxyJump -oProxyCommand=calc
";
    assert_eq!(
        resolve(text, "inner").proxy,
        Some(Proxy::Jump(vec![
            "admin@bastion:2222".into(),
            "edge".into()
        ]))
    );
    let Some(Proxy::Command(argv)) = resolve(text, "piped").proxy else {
        panic!("no command");
    };
    assert_eq!(argv[0], "nc");
    assert_eq!(resolve(text, "direct").proxy, Some(Proxy::Direct));
    assert_eq!(
        resolve(text, "other").proxy,
        Some(Proxy::Jump(vec!["bastion".into()]))
    );
    // A line that does not parse is ignored, so the next one counts.
    assert_eq!(
        resolve(text, "bad").proxy,
        Some(Proxy::Jump(vec!["bastion".into()]))
    );
    assert_eq!(parse_proxy_jump("a,,b"), None);
    assert_eq!(parse_proxy_jump("NONE"), Some(Proxy::Direct));
}

#[test]
fn negation_quotes_and_equals() {
    let lab = resolve(CONFIG, "core-lab");
    assert_eq!(lab.port, Some(22));
    assert_eq!(lab.hostname, None);
    let web = resolve(CONFIG, "web");
    assert_eq!(web.hostname.as_deref(), Some("10.1.2.3"));
    assert_eq!(web.user.as_deref(), Some("global"));
    assert_eq!(web.identity_files[0], r"C:\Users\me\keys\web key");
}

#[test]
fn forwards_accumulate() {
    let text = "\
Host db
    LocalForward 5432 localhost:5432
    RemoteForward 9000 localhost:3000
    RemoteForward 1081
    LocalForward nonsense
    LocalForward /tmp/sock /var/run/docker.sock
    LocalForward 192.168.1.5:8080 web:80
Host *
    DynamicForward 1080
    LocalForward 5432 localhost:5432
    GatewayPorts yes
";
    let c = resolve(text, "db");
    let spec: Vec<String> = c
        .active_forwards()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        spec,
        [
            // GatewayPorts yes: no listen address means every interface.
            "local *:5432 -> localhost:5432",
            "remote localhost:9000 -> localhost:3000",
            // No target: SOCKS on the server; GatewayPorts is the server's.
            "remote SOCKS localhost:1081",
            "local 192.168.1.5:8080 -> web:80",
            "SOCKS *:1080",
        ]
    );
    let plain = resolve(&text.replace("GatewayPorts yes", ""), "db");
    assert_eq!(
        plain.active_forwards()[0].to_string(),
        "local 127.0.0.1:5432 -> localhost:5432"
    );
    let cleared = resolve(&format!("ClearAllForwardings yes\n{text}"), "db");
    assert!(cleared.active_forwards().is_empty());
}

#[test]
fn keepalive_and_timeout() {
    let text = "\
Host sw*
    ServerAliveInterval 5
    ServerAliveCountMax 0
    ConnectTimeout 999999
Host *
    ServerAliveInterval 60
    ServerAliveCountMax 4
    ConnectTimeout x
";
    let c = resolve(text, "sw1");
    assert_eq!(c.server_alive_interval, Some(5));
    assert_eq!(c.server_alive_count_max, Some(4), "0 is not a count");
    assert_eq!(c.connect_timeout, Some(86_400));
    let c = resolve(text, "web");
    assert_eq!(c.server_alive_interval, Some(60));
    assert_eq!(c.connect_timeout, None);
    assert_eq!(
        resolve("ServerAliveInterval 0", "x").server_alive_interval,
        Some(0)
    );
}

#[test]
fn match_blocks_are_skipped() {
    assert_eq!(resolve(CONFIG, "other").user.as_deref(), Some("global"));
}

fn resolve_as(text: &str, name: &str, user: Option<&str>) -> HostConfig {
    let ctx = MatchContext {
        local_user: "jurgen",
        user,
    };
    resolve_for(text, name, &NoIncludes, &ctx)
}

#[test]
fn match_criteria() {
    let text = "\
Match host *.prod.example !originalhost bastion
    User ops
Match user root
    Port 2200
Match localuser jurgen
    ForwardAgent yes
Match originalhost web
    HostName web.prod.example
Match all
    Tag fallback
";
    // HostName is set after the first Match ran, so `host` only sees it
    // for names that are already in the domain.
    let c = resolve_as(text, "db.prod.example", None);
    assert_eq!(c.user.as_deref(), Some("ops"));
    assert_eq!(c.port, None);
    assert_eq!(c.forward_agent, Some(true));
    assert_eq!(c.tag.as_deref(), Some("fallback"));
    let c = resolve_as(text, "web", Some("root"));
    assert_eq!(c.user, None);
    assert_eq!(c.port, Some(2200));
    assert_eq!(c.hostname.as_deref(), Some("web.prod.example"));
    // Without a local user `localuser` cannot match.
    assert_eq!(resolve(text, "x").forward_agent, None);
}

#[test]
fn match_host_sees_the_hostname_so_far() {
    let text = "\
Host web
    HostName %h.lan
Match host *.lan
    User lan
";
    assert_eq!(resolve(text, "web").user.as_deref(), Some("lan"));
    assert_eq!(resolve(text, "web.lan").user.as_deref(), Some("lan"));
    assert_eq!(resolve(text, "other").user, None);
}

#[test]
fn match_exec_and_unknown_criteria_never_match() {
    let text = "\
Match exec \"true\"
    User a
Match localnetwork 10.0.0.0/8
    User b
Match frobnicate
    User c
Match !exec \"false\" host x
    User d
Match host
    User e
";
    assert_eq!(resolve(text, "x").user, None);
    assert_eq!(resolve(text, "y").user, None);
}

#[test]
fn match_final_applies_in_a_second_pass() {
    let text = "\
Match final host *.example
    Port 2222
Host db
    HostName db.example
Match canonical
    User late
Host *
    User early
";
    let c = resolve(text, "db");
    assert_eq!(c.port, Some(2222));
    // The first pass set User already, and the first value wins.
    assert_eq!(c.user.as_deref(), Some("early"));
    assert_eq!(
        resolve("Match !final\n User first\n", "x").user.as_deref(),
        Some("first")
    );
}

#[test]
fn session_and_key_keywords() {
    let text = r#"
Host build
    ForwardAgent yes
    IdentitiesOnly yes
    IdentityAgent none
    CertificateFile ~/.ssh/id_ed25519-cert.pub
    CertificateFile ~/.ssh/other-cert.pub
    SendEnv LANG LC_* 9BAD BAD-NAME
    SendEnv -LC_ALL GIT_*
    SetEnv EDITOR=vim "GREETING=hello world" EDITOR=nano bad-name=x
    RemoteCommand tmux new -A -s "my session"
    RequestTTY force
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_hosts_build "C:\keys\more hosts"
    HostKeyAlias build.lan
    AddressFamily inet6
Host *
    ForwardAgent no
    RemoteCommand ls
    StrictHostKeyChecking yes
    UserKnownHostsFile none
"#;
    let c = resolve(text, "build");
    assert_eq!(c.forward_agent, Some(true));
    assert_eq!(c.identities_only, Some(true));
    assert_eq!(c.identity_agent.as_deref(), Some("none"));
    assert_eq!(
        c.certificate_files,
        vec!["~/.ssh/id_ed25519-cert.pub", "~/.ssh/other-cert.pub"]
    );
    assert_eq!(c.send_env, vec!["LANG", "LC_*", "GIT_*"]);
    assert_eq!(
        c.set_env,
        vec![
            ("EDITOR".to_owned(), "vim".to_owned()),
            ("GREETING".to_owned(), "hello world".to_owned())
        ]
    );
    assert_eq!(
        c.remote_command.as_deref(),
        Some(r#"tmux new -A -s "my session""#)
    );
    assert_eq!(c.request_tty, Some(RequestTty::Force));
    assert_eq!(
        c.strict_host_key_checking,
        Some(StrictHostKeyChecking::AcceptNew)
    );
    assert_eq!(
        c.user_known_hosts_files,
        Some(vec![
            "~/.ssh/known_hosts_build".to_owned(),
            r"C:\keys\more hosts".to_owned()
        ])
    );
    assert_eq!(c.host_key_alias.as_deref(), Some("build.lan"));
    assert_eq!(c.address_family, Some(AddressFamily::Inet6));

    let c = resolve(text, "other");
    assert_eq!(c.forward_agent, Some(false));
    assert_eq!(c.remote_command.as_deref(), Some("ls"));
    assert_eq!(c.user_known_hosts_files, Some(Vec::new()));
    let c = resolve("RemoteCommand none\nRemoteCommand ls\n", "x");
    assert_eq!(c.remote_command.as_deref(), Some(""));
}

/// Serves included files from a list.
struct Files(Vec<(&'static str, &'static str)>);

impl Includes for Files {
    fn read(&self, pattern: &str) -> Vec<(String, String)> {
        self.0
            .iter()
            .filter(|(name, _)| match_pattern(name, pattern))
            .map(|(n, t)| ((*n).to_owned(), (*t).to_owned()))
            .collect()
    }
}

#[test]
fn self_including_configs_stay_small() {
    // `Include *` in ~/.ssh/config matches config itself: three files that
    // each include all three would be 3^16 copies.
    let text = "Include *\nHost h\n  User u\n";
    let all = Files(vec![("config", text), ("a", text), ("b", text)]);
    let started = std::time::Instant::now();
    let ctx = MatchContext::default();
    assert_eq!(
        resolve_for(text, "h", &all, &ctx).user.as_deref(),
        Some("u")
    );
    assert!(lines(text, &all).len() <= MAX_LINES + MAX_INCLUDE_DEPTH);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

const MAIN: &str = "\
Include work*
# folder: Home lab
Host nas pi, router *.lan
    Tag dev
Host !nas *
    User me
Host gateway
    Include conditional
";

fn files() -> Files {
    Files(vec![
        (
            "work-eu",
            "Host db1 db2\n  HostName %h.eu.example\n  Tag production\nHost nas\n  Port 2222\n",
        ),
        ("work-us", "# folder: US\nHost web-us\n"),
        ("conditional", "Port 2200\nHost late\n  User late\n"),
    ])
}

#[test]
fn lists_hosts_with_folders() {
    let list = hosts(MAIN, &files());
    let names: Vec<(&str, Option<&str>)> = list
        .iter()
        .map(|h| (h.name.as_str(), h.folder.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("db1", Some("work-eu")),
            ("db2", Some("work-eu")),
            ("nas", Some("work-eu")),
            ("web-us", Some("US")),
            ("pi", Some("Home lab")),
            ("router", Some("Home lab")),
            ("gateway", Some("Home lab")),
            ("late", Some("Home lab")),
        ]
    );
}

#[test]
fn includes_apply_in_place() {
    let f = files();
    let r = |name| resolve_for(MAIN, name, &f, &MatchContext::default());
    let db = r("db2");
    assert_eq!(db.hostname.as_deref(), Some("%h.eu.example"));
    assert_eq!(db.tag.as_deref(), Some("production"));
    assert_eq!(db.user.as_deref(), Some("me"));
    // The included file's port wins: it comes first.
    assert_eq!(r("nas").port, Some(2222));
    assert_eq!(r("nas").tag.as_deref(), Some("dev"));
    assert_eq!(resolve(MAIN, "db2").hostname, None);
    // Included inside `Host gateway`: only gateway gets the port, and the
    // Host line inside the conditional include never matches.
    assert_eq!(r("gateway").port, Some(2200));
    assert_eq!(r("web").port, None);
    assert_eq!(r("late").user.as_deref(), Some("me"));
}

#[test]
fn include_loops_stop() {
    let looped = Files(vec![("self", "Include self\nHost x\n")]);
    assert_eq!(hosts("Include self", &looped).len(), 1);
}

#[test]
fn expands_tokens() {
    assert_eq!(
        expand_path("~/.ssh/%r@%h_%u%%", r"C:\Users\me", "me", "srv", "root"),
        r"C:\Users\me/.ssh/root@srv_me%"
    );
    assert_eq!(expand_path("~user/x", "H", "u", "h", "r"), "~user/x");
    assert_eq!(expand_hostname("%h.lan%%", "web"), "web.lan%");
}

#[test]
fn destinations() {
    let d = |s| parse_destination(s);
    assert_eq!(d("host"), Some((None, "host".into(), None)));
    assert_eq!(
        d("me@host.example:2222"),
        Some((Some("me".into()), "host.example".into(), Some(2222)))
    );
    assert_eq!(
        d("a@b@host"),
        Some((Some("a@b".into()), "host".into(), None))
    );
    assert_eq!(d("[::1]:22"), Some((None, "::1".into(), Some(22))));
    assert_eq!(d("fe80::1"), Some((None, "fe80::1".into(), None)));
    assert_eq!(d("host:0"), None);
    assert_eq!(d("host:x"), None);
    assert_eq!(d("[a:b]:22"), None);
    assert_eq!(d("@host"), None);
    assert_eq!(d("ho st"), None);
    assert_eq!(d("-oProxyCommand=x"), None);
    assert_eq!(d("-l@host"), None);
}

#[test]
fn patterns() {
    assert!(match_pattern("db1.prod.example.com", "*.prod.example.com"));
    assert!(match_pattern("DB1.Prod.Example.com", "*.prod.example.com"));
    assert!(!match_pattern("prod.example.com", "*.prod.example.com"));
    assert!(match_pattern("web-03", "web-0?"));
    assert!(!match_pattern("", "?"));
    assert!(match_pattern("abcbcd", "a*bcd"));
    let text = "a".repeat(10_000);
    assert!(!match_pattern(&text, &format!("{}b", "*a".repeat(50))));
}

const CTX: ProfileContext<'static> = ProfileContext {
    home: "/home/jk",
    local_user: "jk",
};

const ROUTED: &str = "\
Host app
    HostName 10.0.0.5
    User deploy
    ProxyJump bastion
    LocalForward 8080 localhost:80
    ServerAliveInterval 15
    RemoteCommand top
    ForwardAgent yes
Host bastion
    HostName bastion.example.org
    Port 2222
    IdentityFile ~/.ssh/%r_bastion
    ProxyJump edge
Host edge
    HostName edge.example.org
Host loop1
    ProxyJump loop2
Host loop2
    ProxyJump loop1
Host piped
    ProxyCommand nc %h %p
Host *
    IdentityFile ~/.ssh/id_ed25519
";

#[test]
fn profiles_from_the_config() {
    let app = profile_for(ROUTED, "app", &NoIncludes, &CTX, Some("work")).unwrap();
    let p = &app.profile;
    assert_eq!(p.id, "ssh-config:app");
    assert_eq!((p.name.as_str(), p.group.as_str()), ("app", "work"));
    assert_eq!(
        (p.host.as_str(), p.port, p.user.as_str()),
        ("10.0.0.5", 22, "deploy")
    );
    assert_eq!(
        p.auth,
        AuthPreference::KeyFile {
            path: "/home/jk/.ssh/id_ed25519".into()
        }
    );
    assert_eq!(p.keepalive_secs, 15);
    assert_eq!(p.jump, vec![JumpHost::Profile("ssh-config:bastion".into())]);
    assert_eq!(p.forwards.len(), 1);
    assert_eq!(app.blocked, None);
    assert_eq!(app.ignored, vec!["RemoteCommand"]);
    assert_eq!(p.validate(), Ok(()));
    // ForwardAgent is the profile's now, not ignored; off where unset.
    assert!(p.forward_agent);

    // Given user and port win; the key path sees the user.
    let b = profile_for(ROUTED, "root@bastion:2200", &NoIncludes, &CTX, None).unwrap();
    assert_eq!((b.profile.user.as_str(), b.profile.port), ("root", 2200));
    assert_eq!(
        b.profile.auth,
        AuthPreference::KeyFile {
            path: "/home/jk/.ssh/root_bastion".into()
        }
    );
    // Not in the config at all: as `ssh name` would, with the local user.
    let plain = profile_for("", "box.lan", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(
        (plain.profile.host.as_str(), plain.profile.user.as_str()),
        ("box.lan", "jk")
    );
    assert_eq!(plain.profile.auth, AuthPreference::Agent);
    assert!(!plain.profile.forward_agent);
    assert!(profile_for("", "-oProxyCommand=x", &NoIncludes, &CTX, None).is_none());
    // ProxyCommand cannot be followed, so the host is blocked rather than
    // connected directly.
    let piped = profile_for(ROUTED, "piped", &NoIncludes, &CTX, None).unwrap();
    assert!(piped.blocked.is_some());
}

#[test]
fn proxy_tool_commands_become_the_profiles_proxy() {
    use crate::proxy::Kind;
    let text = "Host socks\n    ProxyCommand /usr/bin/nc -X 5 -x proxy.corp:1081 %h %p\n\
                Host web\n    ProxyCommand ncat --proxy me@proxy.corp --proxy-type http %h %p\n\
                Host shell\n    ProxyCommand sh -c 'nc -X 5 -x p:1080 %h %p'\n";
    let socks = profile_for(text, "socks", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(socks.blocked, None);
    let proxy = socks.profile.proxy.unwrap();
    assert_eq!(
        (proxy.kind, proxy.host.as_str(), proxy.port),
        (Kind::Socks5, "proxy.corp", 1081)
    );
    let web = profile_for(text, "web", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(
        web.profile.proxy.unwrap().to_string(),
        "http://me@proxy.corp:3128"
    );
    // Anything else still needs a program, so it stays blocked.
    let shell = profile_for(text, "shell", &NoIncludes, &CTX, None).unwrap();
    assert!(shell.blocked.is_some());
    assert_eq!(shell.profile.proxy, None);
    // Its words, for an application that runs it.
    assert_eq!(
        shell.profile.proxy_command,
        ["sh", "-c", "nc -X 5 -x p:1080 %h %p"]
    );
    assert!(socks.profile.proxy_command.is_empty());
    // A line that needs a shell has no words to run.
    let piped = "Host p\n    ProxyCommand ssh gw nc %h %p | tee log\n";
    let p = profile_for(piped, "p", &NoIncludes, &CTX, None).unwrap();
    assert!(p.blocked.unwrap().contains("shell"));
    assert!(p.profile.proxy_command.is_empty());
}

#[test]
fn shell_words_split_as_sh_does() {
    let w = |s: &str| shell_words(s).map(|v| v.join("|"));
    assert_eq!(
        w(r#"a 'b c' "d \"e\"" f\ g h#i"#).unwrap(),
        r#"a|b c|d "e"|f g|h#i"#
    );
    assert_eq!(
        w(r#"tool "C:\Program Files\x" %h:%p"#).unwrap(),
        r#"tool|C:\Program Files\x|%h:%p"#
    );
    assert_eq!(w("  ").unwrap(), "");
    for bad in [
        "a | b",
        "a; b",
        "a && b",
        "a > f",
        "echo $HOME",
        "a `b`",
        "\"$x\"",
        "'open",
        "a *",
        "~/bin/x",
        "a #c",
    ] {
        assert_eq!(shell_words(bad), None, "{bad}");
    }
}

#[test]
fn proxy_command_tokens_fill_the_arguments_only() {
    let argv: Vec<String> = ["%h-tool", "-u", "%r", "%h:%p", "%n", "100%%", "%C", "x%"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let (program, args) = expand_proxy_command(&argv, "srv", 2222, "me", "alias").unwrap();
    assert_eq!(program, "%h-tool");
    assert_eq!(args, ["-u", "me", "srv:2222", "alias", "100%", "%C", "x%"]);
    assert!(expand_proxy_command(&[], "h", 22, "u", "a").is_none());
}

#[test]
fn routes_resolve_through_the_config() {
    let app = profile_for(ROUTED, "app", &NoIncludes, &CTX, None)
        .unwrap()
        .profile;
    let hops = route(ROUTED, &app, &NoIncludes, &CTX);
    let mut list = ProfileList::new();
    for h in hops {
        list.upsert(h.profile);
    }
    let chain = list.jump_chain(&app).unwrap();
    let names: Vec<(&str, &str, u16)> = chain
        .iter()
        .map(|p| (p.name.as_str(), p.host.as_str(), p.port))
        .collect();
    assert_eq!(
        names,
        [
            ("edge", "edge.example.org", 22),
            ("bastion", "bastion.example.org", 2222)
        ]
    );

    // A loop of ProxyJumps is reported, not followed forever.
    let l = profile_for(ROUTED, "loop1", &NoIncludes, &CTX, None)
        .unwrap()
        .profile;
    let mut list = ProfileList::new();
    for h in route(ROUTED, &l, &NoIncludes, &CTX) {
        list.upsert(h.profile);
    }
    assert!(list.jump_chain(&l).is_err());
}

#[test]
fn older_algorithms_in_the_config_turn_the_legacy_switch_on() {
    let p = |text: &str| {
        profile_for(text, "old", &NoIncludes, &CTX, None)
            .unwrap()
            .profile
            .legacy_algorithms
    };
    assert!(p(
        "Host old\n  KexAlgorithms +diffie-hellman-group14-sha256\n"
    ));
    assert!(p("Host old\n  Ciphers aes128-ctr,aes256-gcm@openssh.com\n"));
    assert!(p("Host old\n  MACs ^hmac-sha2-256\n"));
    assert!(!p("Host old\n  KexAlgorithms curve25519-sha256\n"));
    assert!(!p("Host old\n  Ciphers -aes128-ctr\n"));
    // SHA-1 and CBC stay off, and do not turn the switch on.
    assert!(!p(
        "Host old\n  KexAlgorithms +diffie-hellman-group1-sha1\n  Ciphers +aes128-cbc\n"
    ));
    // The first value counts, as in OpenSSH.
    assert!(!p(
        "Host old\n  Ciphers aes256-gcm@openssh.com\nHost *\n  Ciphers +aes128-ctr\n"
    ));
}

#[test]
fn forward_x11_from_the_config() {
    let p = |text: &str| {
        profile_for(text, "h", &NoIncludes, &CTX, None)
            .unwrap()
            .profile
            .forward_x11
    };
    assert!(p("Host h\n  ForwardX11 yes\n"));
    assert!(!p("Host h\n  ForwardX11 no\nHost *\n  ForwardX11 yes\n"));
    assert!(!p("Host h\n  User x\n"));
}

#[test]
fn update_host_keys_from_the_config() {
    let p = |text: &str| {
        profile_for(text, "h", &NoIncludes, &CTX, None)
            .unwrap()
            .profile
            .update_host_keys
    };
    assert!(p("Host h\n  User x\n"));
    assert!(p("Host h\n  UpdateHostKeys ask\n"));
    assert!(!p("Host h\n  UpdateHostKeys no\n"));
}

#[test]
fn verify_host_key_dns_from_the_config() {
    use crate::config::VerifyHostKeyDns as V;
    let p = |text: &str| {
        profile_for(text, "h", &NoIncludes, &CTX, None)
            .unwrap()
            .profile
            .verify_host_key_dns
    };
    assert_eq!(p("Host h\n  User x\n"), V::No);
    assert_eq!(p("Host h\n  VerifyHostKeyDNS ask\n"), V::Ask);
    assert_eq!(p("Host h\n  VerifyHostKeyDNS yes\n"), V::Yes);
    assert_eq!(p("Host h\n  VerifyHostKeyDNS no\n"), V::No);
}

#[test]
fn session_type_none_is_tunnels_only() {
    let text =
        "Host t\n  SessionType none\n  LocalForward 8080 db:80\nHost s\n  SessionType subsystem\n";
    let t = profile_for(text, "t", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(t.profile.kind, crate::config::Kind::Tunnels);
    assert_eq!(t.profile.forwards.len(), 1);
    assert!(!t.ignored.contains(&"SessionType"), "{:?}", t.ignored);
    let s = profile_for(text, "s", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(s.profile.kind, crate::config::Kind::Terminal);
    assert!(s.ignored.contains(&"SessionType"));
}

#[test]
fn a_hosts_tag_becomes_its_profile_tag() {
    let text = "Host web\n    Tag production\nHost odd\n    Tag \"two words\"\nHost plain\n";
    let web = profile_for(text, "web", &NoIncludes, &CTX, None).unwrap();
    assert_eq!(web.profile.tags, ["production"]);
    let plain = profile_for(text, "plain", &NoIncludes, &CTX, None).unwrap();
    assert!(plain.profile.tags.is_empty());
    let odd = profile_for(text, "odd", &NoIncludes, &CTX, None).unwrap();
    assert!(odd.profile.tags.is_empty(), "{:?}", odd.profile.tags);
}
