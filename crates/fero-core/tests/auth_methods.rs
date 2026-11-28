// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Password and keyboard-interactive authentication against an in-process
//! russh server over an in-memory pipe.
//!
//! An unprivileged OpenSSH server cannot check passwords (that needs root
//! and PAM), so these two methods are tested against russh's server side.
//! Real-server coverage for keys, the agent and host keys is in `openssh.rs`.

use std::borrow::Cow;
use std::io;
use std::sync::{Arc, Mutex};

use fero_core::Error;
use fero_core::hostkeys::{KnownHostsStore, RejectUnknown};
use fero_core::ssh::{
    AuthMethod, AuthResult, ConnectOptions, KbdInteractivePrompter, KbdRequest, PrivateKey, Session,
};
use fero_core::traits::{BoxFuture, BoxedStream, Connector, MemoryStorage, Storage, StorageKey};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{self, Auth, Response};
use russh::{MethodKind, MethodSet};
use zeroize::Zeroizing;

const HOST: &str = "inprocess.test";

fn server_key() -> PrivateKey {
    // Fixed seed: a test-only key that never leaves this process.
    PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]))
}

#[derive(Clone)]
struct TestServer;

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "alice" && password == "correct horse" {
            Auth::Accept
        } else {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::Password, MethodKind::KeyboardInteractive][..],
                )),
                partial_success: false,
            }
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Two\u{1b}[31m-factor"),
                instructions: Cow::Borrowed("Enter the code\u{202E}evil\r\nfrom your token."),
                prompts: Cow::Owned(vec![
                    (Cow::Borrowed("Password: "), false),
                    (Cow::Borrowed("Code: "), true),
                ]),
            }),
            Some(answers) => {
                let answers: Vec<Vec<u8>> = answers.map(|b| b.to_vec()).collect();
                Ok(
                    if user == "alice" && answers == [b"correct horse".to_vec(), b"123456".to_vec()]
                    {
                        Auth::Accept
                    } else {
                        Auth::reject()
                    },
                )
            }
        }
    }
}

/// Connector that hands out one end of an in-memory pipe whose other end
/// is served by `TestServer`.
struct PipeConnector;

impl Connector for PipeConnector {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            assert_eq!((host, port), (HOST, 22));
            let (client, server_end) = tokio::io::duplex(64 * 1024);
            let config = Arc::new(server::Config {
                keys: vec![server_key()],
                auth_rejection_time: std::time::Duration::from_millis(0),
                auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
                ..Default::default()
            });
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(config, server_end, TestServer).await {
                    let _ = session.await;
                }
            });
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

async fn connect(user: &str) -> Session {
    let storage = Arc::new(MemoryStorage::new());
    let public = server_key().public_key().to_openssh().unwrap();
    storage
        .write(
            &StorageKey::KnownHosts,
            format!("{HOST} {public}\n").as_bytes(),
        )
        .unwrap();
    Session::connect(
        &ConnectOptions::new(HOST, 22, user),
        &PipeConnector,
        KnownHostsStore::new(storage),
        Arc::new(RejectUnknown),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn password_success_and_failure() {
    let mut s = connect("alice").await;
    // russh on both ends: the post-quantum hybrid key exchange is used.
    assert_eq!(s.negotiated().unwrap().kex, "mlkem768x25519-sha256");
    let r = s
        .authenticate_password(&Zeroizing::new("wrong".into()))
        .await
        .unwrap();
    match r {
        AuthResult::Failure {
            remaining_methods, ..
        } => {
            assert!(remaining_methods.contains(&AuthMethod::Password));
        }
        AuthResult::Success => panic!("wrong password accepted"),
    }
    let r = s
        .authenticate_password(&Zeroizing::new("correct horse".into()))
        .await
        .unwrap();
    assert!(r.is_success());
}

/// Records the request and answers with fixed values.
struct FixedPrompter {
    answers: Option<Vec<&'static str>>,
    seen: Mutex<Vec<KbdRequest>>,
}

impl KbdInteractivePrompter for FixedPrompter {
    fn respond<'a>(
        &'a self,
        request: &'a KbdRequest,
    ) -> BoxFuture<'a, Option<Vec<Zeroizing<String>>>> {
        self.seen.lock().unwrap().push(request.clone());
        let answers = self
            .answers
            .as_ref()
            .map(|a| a.iter().map(|s| Zeroizing::new((*s).to_owned())).collect());
        Box::pin(async move { answers })
    }
}

#[tokio::test]
async fn keyboard_interactive_sanitises_prompts_and_authenticates() {
    let mut s = connect("alice").await;
    let prompter = FixedPrompter {
        answers: Some(vec!["correct horse", "123456"]),
        seen: Mutex::new(Vec::new()),
    };
    let r = s
        .authenticate_keyboard_interactive(&prompter)
        .await
        .unwrap();
    assert!(r.is_success(), "{r:?}");

    let seen = prompter.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let req = &seen[0];
    // Escape and bidi characters removed, CRLF kept as a newline.
    assert_eq!(req.name, "Two[31m-factor");
    assert_eq!(req.instructions, "Enter the codeevil\nfrom your token.");
    assert_eq!(req.prompts.len(), 2);
    assert_eq!(req.prompts[0].prompt, "Password: ");
    assert!(!req.prompts[0].echo);
    assert!(req.prompts[1].echo);
}

#[tokio::test]
async fn keyboard_interactive_wrong_answers_fail() {
    let mut s = connect("alice").await;
    let prompter = FixedPrompter {
        answers: Some(vec!["correct horse", "000000"]),
        seen: Mutex::new(Vec::new()),
    };
    let r = s
        .authenticate_keyboard_interactive(&prompter)
        .await
        .unwrap();
    assert!(!r.is_success());
}

#[tokio::test]
async fn keyboard_interactive_can_be_cancelled() {
    let mut s = connect("alice").await;
    let prompter = FixedPrompter {
        answers: None,
        seen: Mutex::new(Vec::new()),
    };
    let err = s
        .authenticate_keyboard_interactive(&prompter)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::AuthCancelled), "{err}");
}

#[tokio::test]
async fn keyboard_interactive_answer_count_is_checked() {
    let mut s = connect("alice").await;
    let prompter = FixedPrompter {
        answers: Some(vec!["only one"]),
        seen: Mutex::new(Vec::new()),
    };
    let err = s
        .authenticate_keyboard_interactive(&prompter)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::WrongAnswerCount {
                expected: 2,
                got: 1
            }
        ),
        "{err}"
    );
}
