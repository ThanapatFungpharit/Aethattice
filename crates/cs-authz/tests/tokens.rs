//! Consistency contexts and decision tickets (M2 contract §6.3, §6.4; 6.4-3, 6.4-8, 6.4-9,
//! 6.4-10, C.2-7). No database needed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::result_large_err
)]

use cs_authz::ads::Decision;
use cs_authz::requirement::{Epoch, Requirement};
use cs_authz::tokens::{
    ArtifactSigner, CONSISTENCY_TOKEN_INVALID, ContextIssuer, ContextSpec, Expect, TicketExpect,
    TicketSpec, TokenRejection, envelope_context, issue_ticket, split_header, verify_context,
    verify_ticket,
};
use cs_common::error::{Code, ErrorCode};
use cs_common::id::{ResourceId, SessionId, TenantId};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::SigningKey;
use cs_crypto::sig::{self, Context, KeyId, LocalSigner, StaticKeyResolver};
use serde::Serialize;
use std::sync::Arc;
use uuid::Uuid;

const AUD: &str = "https://api.example.test";

struct Keys {
    ctx: ArtifactSigner,
    ticket: ArtifactSigner,
    resolver: StaticKeyResolver,
    shared: Arc<LocalSigner>,
}

/// Separate keys per artifact, plus one key registered for every context (so that type
/// confusion is caught by the signing context alone, not only by key binding).
fn keys() -> Keys {
    let ck = KeyId::new("consistency", 1).unwrap();
    let tk = KeyId::new("ticket", 1).unwrap();
    let sk = KeyId::new("shared", 1).unwrap();
    let c = Arc::new(LocalSigner::new(
        ck.clone(),
        SigningKey::from_bytes(&[1; 32]),
    ));
    let t = Arc::new(LocalSigner::new(
        tk.clone(),
        SigningKey::from_bytes(&[2; 32]),
    ));
    let s = Arc::new(LocalSigner::new(
        sk.clone(),
        SigningKey::from_bytes(&[3; 32]),
    ));
    let mut r = StaticKeyResolver::new();
    r.insert(
        ck.clone(),
        c.verifying_key(),
        &[Context::ConsistencyContext],
    );
    r.insert(tk.clone(), t.verifying_key(), &[Context::DecisionTicket]);
    r.insert(sk, s.verifying_key(), &Context::ALL);
    Keys {
        ctx: ArtifactSigner {
            key_id: ck,
            signer: c,
        },
        ticket: ArtifactSigner {
            key_id: tk,
            signer: t,
        },
        resolver: r,
        shared: s,
    }
}

fn comp(d: DomainId, p: u32, pos: u64) -> VectorComponent {
    VectorComponent {
        cluster_id: Uuid::from_bytes([9; 16]),
        domain_id: d,
        partition: p,
        position: pos,
    }
}

fn req(cs: Vec<VectorComponent>, e: Epoch) -> Requirement {
    Requirement::new(ConsistencyVector::from_components(cs).unwrap(), e)
}

fn issuer(k: &Keys) -> ContextIssuer {
    ContextIssuer {
        iss: "https://issuer.example.test".into(),
        signer: k.ctx.clone(),
    }
}

fn reason(r: Result<impl std::fmt::Debug, TokenRejection>) -> TokenRejection {
    r.expect_err("must be rejected")
}

#[test]
fn context_roundtrip_and_server_side_merge() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let written = req(vec![comp(DomainId::Resources, 3, 10)], Epoch::new(0, 2));
    let carried = req(
        vec![
            comp(DomainId::Resources, 3, 7),
            comp(DomainId::Identity, 1, 4),
        ],
        Epoch::new(0, 5),
    );
    let t = issuer(&k)
        .issue(ContextSpec {
            tid,
            sub: "user:a",
            aud: AUD,
            written: &written,
            carried: &carried,
            affected: vec![("resource".into(), Uuid::nil(), 1)],
            now_s: 1000,
            ttl_s: 600,
        })
        .unwrap();
    let e = Expect {
        tid,
        sub: "user:a",
        aud: AUD,
        now_s: 1001,
    };
    let v = verify_context(&t, &k.resolver, &e).unwrap();
    // Merge never loses a component: the newest context carries every earlier requirement.
    assert!(v.requirement.vector.dominates(&written.vector));
    assert!(v.requirement.vector.dominates(&carried.vector));
    assert_eq!(v.requirement.epoch, Epoch::new(0, 5));
    assert_eq!(v.requirement.vector.len(), 2);
    assert_eq!(v.exp, 1600);
    assert_eq!(envelope_context(&t).unwrap(), Context::ConsistencyContext);
}

#[test]
fn context_rejections() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let r = req(vec![comp(DomainId::Resources, 0, 1)], Epoch::ZERO);
    let t = issuer(&k)
        .issue(ContextSpec {
            tid,
            sub: "user:a",
            aud: AUD,
            written: &r,
            carried: &Requirement::default(),
            affected: vec![],
            now_s: 1000,
            ttl_s: 600,
        })
        .unwrap();
    let ok = Expect {
        tid,
        sub: "user:a",
        aud: AUD,
        now_s: 1000,
    };
    assert!(verify_context(&t, &k.resolver, &ok).is_ok());
    let other = TenantId::generate().unwrap();
    assert_eq!(
        reason(verify_context(
            &t,
            &k.resolver,
            &Expect { tid: other, ..ok }
        )),
        TokenRejection::WrongTenant
    );
    assert_eq!(
        reason(verify_context(
            &t,
            &k.resolver,
            &Expect {
                sub: "user:b",
                ..ok
            }
        )),
        TokenRejection::WrongSubject
    );
    assert_eq!(
        reason(verify_context(
            &t,
            &k.resolver,
            &Expect { aud: "other", ..ok }
        )),
        TokenRejection::WrongAudience
    );
    assert_eq!(
        reason(verify_context(
            &t,
            &k.resolver,
            &Expect { now_s: 1600, ..ok }
        )),
        TokenRejection::Expired
    );
    // Tamper: flip a payload character.
    let mut b = t.clone().into_bytes();
    let i = b.len() / 2;
    b[i] = if b[i] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(b).unwrap();
    assert!(matches!(
        reason(verify_context(&tampered, &k.resolver, &ok)),
        TokenRejection::BadSignature | TokenRejection::Malformed
    ));
    // Unknown key.
    assert_eq!(
        reason(verify_context(&t, &StaticKeyResolver::new(), &ok)),
        TokenRejection::BadSignature
    );
    // Error mapping: invalid_request / consistency_token_invalid, never ignored.
    let e = TokenRejection::Expired.into_consistency_error();
    assert_eq!(e.code(), &Code::Core(ErrorCode::InvalidRequest));
    assert_eq!(e.field_errors()[0].code, CONSISTENCY_TOKEN_INVALID);
}

#[derive(Serialize)]
struct FakeContext {
    v: u64,
    tid: TenantId,
    pad: serde_bytes_like::Bytes,
}

mod serde_bytes_like {
    use serde::{Serialize, Serializer};
    pub struct Bytes(pub Vec<u8>);
    impl Serialize for Bytes {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(&self.0)
        }
    }
}

#[test]
fn unknown_version_and_oversized_rejected() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let ok = Expect {
        tid,
        sub: "user:a",
        aud: AUD,
        now_s: 1,
    };
    let v2 = sig::sign(
        Context::ConsistencyContext,
        &k.ctx.key_id,
        &FakeContext {
            v: 2,
            tid,
            pad: serde_bytes_like::Bytes(vec![]),
        },
        k.ctx.signer.as_ref(),
    )
    .unwrap();
    assert_eq!(
        reason(verify_context(&sig::to_text(&v2), &k.resolver, &ok)),
        TokenRejection::UnknownVersion
    );
    // A validly signed v1 envelope larger than 2 KiB is rejected before decoding.
    let big = sig::sign(
        Context::ConsistencyContext,
        &k.ctx.key_id,
        &FakeContext {
            v: 1,
            tid,
            pad: serde_bytes_like::Bytes(vec![0; 3000]),
        },
        k.ctx.signer.as_ref(),
    )
    .unwrap();
    assert_eq!(
        reason(verify_context(&sig::to_text(&big), &k.resolver, &ok)),
        TokenRejection::Oversized
    );
    // Schema mismatch with v = 1 is malformed.
    let small = sig::sign(
        Context::ConsistencyContext,
        &k.ctx.key_id,
        &FakeContext {
            v: 1,
            tid,
            pad: serde_bytes_like::Bytes(vec![1]),
        },
        k.ctx.signer.as_ref(),
    )
    .unwrap();
    assert_eq!(
        reason(verify_context(&sig::to_text(&small), &k.resolver, &ok)),
        TokenRejection::Malformed
    );
}

#[test]
fn affected_hints_truncated_at_32_but_vector_never() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let r = req(
        (0..16).map(|p| comp(DomainId::Resources, p, 1)).collect(),
        Epoch::ZERO,
    );
    let affected: Vec<_> = (0..40)
        .map(|i| ("resource".to_owned(), Uuid::from_u128(i), 1))
        .collect();
    let t = issuer(&k)
        .issue(ContextSpec {
            tid,
            sub: "user:a",
            aud: AUD,
            written: &r,
            carried: &Requirement::default(),
            affected: affected.clone(),
            now_s: 1,
            ttl_s: 60,
        })
        .unwrap();
    let v = verify_context(
        &t,
        &k.resolver,
        &Expect {
            tid,
            sub: "user:a",
            aud: AUD,
            now_s: 2,
        },
    )
    .unwrap();
    assert!(v.affected_truncated);
    assert_eq!(v.affected, affected[..32].to_vec());
    assert_eq!(v.requirement.vector.len(), 16);
    // A context that cannot fit 2 KiB for another reason is an internal error, never truncated.
    let huge = req(
        (0..64)
            .map(|p| comp(DomainId::Resources, p, u64::MAX))
            .collect(),
        Epoch::ZERO,
    );
    let e = issuer(&k)
        .issue(ContextSpec {
            tid,
            sub: "user:a",
            aud: AUD,
            written: &huge,
            carried: &Requirement::default(),
            affected: vec![],
            now_s: 1,
            ttl_s: 60,
        })
        .unwrap_err();
    assert_eq!(e.code(), &Code::Core(ErrorCode::Internal));
}

#[test]
fn header_split_limits() {
    assert_eq!(split_header("a, b,c").unwrap(), vec!["a", "b", "c"]);
    assert_eq!(split_header("a,b,c,d,e"), Err(TokenRejection::TooMany));
    assert_eq!(split_header("a,,b"), Err(TokenRejection::Malformed));
}

fn decision(allow: bool, expires_at_ms: i64) -> Decision {
    Decision {
        allow,
        snapshot_id: [7; 32],
        vector: ConsistencyVector::new(),
        epoch: Epoch::new(0, 3),
        schema_version: None,
        inputs: vec![],
        evaluated_at_ms: 0,
        expires_at_ms,
    }
}

#[test]
fn ticket_issue_verify_and_rejections() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let resource = ResourceId::generate().unwrap();
    let spec = TicketSpec {
        tid,
        sub: "user:a",
        sid: Some(SessionId::generate().unwrap()),
        aud: "storage",
        op: "read",
        resource,
        version_or_channel: "v1",
        now_s: 1000,
        ttl_s: 60,
    };
    let (id, t) = issue_ticket(&k.ticket, &decision(true, 2_000_000), spec.clone()).unwrap();
    let e = TicketExpect {
        tid,
        aud: "storage",
        now_s: 1001,
    };
    let c = verify_ticket(&t, &k.resolver, &e).unwrap();
    assert_eq!(c.ticket_id, id);
    assert_eq!(c.resource, resource);
    assert_eq!(c.snapshot_id, vec![7; 32]);
    assert_eq!(c.epoch, [0, 3]);
    assert_eq!(c.exp, 1060);
    // Never outlives the decision.
    let (_, t2) = issue_ticket(&k.ticket, &decision(true, 1_010_000), spec.clone()).unwrap();
    assert_eq!(verify_ticket(&t2, &k.resolver, &e).unwrap().exp, 1010);
    // Denials get no ticket.
    assert!(issue_ticket(&k.ticket, &decision(false, 2_000_000), spec.clone()).is_err());
    assert_eq!(
        reason(verify_ticket(
            &t,
            &k.resolver,
            &TicketExpect { now_s: 1060, ..e }
        )),
        TokenRejection::Expired
    );
    assert_eq!(
        reason(verify_ticket(
            &t,
            &k.resolver,
            &TicketExpect {
                aud: "realtime",
                ..e
            }
        )),
        TokenRejection::WrongAudience
    );
    assert_eq!(
        reason(verify_ticket(
            &t,
            &k.resolver,
            &TicketExpect {
                tid: TenantId::generate().unwrap(),
                ..e
            }
        )),
        TokenRejection::WrongTenant
    );
}

#[test]
fn artifact_type_confusion_is_rejected() {
    let k = keys();
    let tid = TenantId::generate().unwrap();
    // Context and ticket signed with a key valid for every context: the signing context alone
    // keeps them apart.
    let shared = ArtifactSigner {
        key_id: KeyId::new("shared", 1).unwrap(),
        signer: k.shared.clone(),
    };
    let ctx = ContextIssuer {
        iss: "i".into(),
        signer: shared.clone(),
    }
    .issue(ContextSpec {
        tid,
        sub: "user:a",
        aud: "storage",
        written: &Requirement::default(),
        carried: &Requirement::default(),
        affected: vec![],
        now_s: 1,
        ttl_s: 60,
    })
    .unwrap();
    let te = TicketExpect {
        tid,
        aud: "storage",
        now_s: 2,
    };
    assert_eq!(
        reason(verify_ticket(&ctx, &k.resolver, &te)),
        TokenRejection::WrongArtifact
    );
    let (_, ticket) = issue_ticket(
        &shared,
        &decision(true, 1_000_000),
        TicketSpec {
            tid,
            sub: "user:a",
            sid: None,
            aud: "storage",
            op: "read",
            resource: ResourceId::generate().unwrap(),
            version_or_channel: "v",
            now_s: 1,
            ttl_s: 60,
        },
    )
    .unwrap();
    let ce = Expect {
        tid,
        sub: "user:a",
        aud: "storage",
        now_s: 2,
    };
    assert_eq!(
        reason(verify_context(&ticket, &k.resolver, &ce)),
        TokenRejection::WrongArtifact
    );
    assert_eq!(envelope_context(&ticket).unwrap(), Context::DecisionTicket);
}

#[test]
fn full_tenant_vector_fits_the_context_limit() {
    // §6.1: a tenant vector is ≤ 33 components (16 resources + 16 identity + 1 authz).
    let k = keys();
    let tid = TenantId::generate().unwrap();
    let mut cs: Vec<_> = (0..16)
        .map(|p| comp(DomainId::Resources, p, u64::from(u32::MAX)))
        .collect();
    cs.extend((0..16).map(|p| comp(DomainId::Identity, p, u64::from(u32::MAX))));
    cs.push(comp(DomainId::Authz, 0, u64::from(u32::MAX)));
    let r = req(cs, Epoch::new(1, 1000));
    let issue = |n: usize| {
        issuer(&k).issue(ContextSpec {
            tid,
            sub: "link:01890000-0000-7000-8000-000000000000",
            aud: AUD,
            written: &r,
            carried: &Requirement::default(),
            affected: (0..n)
                .map(|i| {
                    (
                        "resource".to_owned(),
                        Uuid::from_u128(i as u128),
                        u64::from(u32::MAX),
                    )
                })
                .collect(),
            now_s: 1_800_000_000,
            ttl_s: 3600,
        })
    };
    let t = issue(0).unwrap();
    assert!(sig::from_text(&t, 2048).unwrap().len() <= 2048);
    // How many affected hints still fit next to a full vector (contract question: 32 hints
    // plus a full vector exceed 2 KiB, which the contract makes an internal error).
    let fit = (0..=32).take_while(|n| issue(*n).is_ok()).count();
    eprintln!(
        "affected hints that fit with a full 33-component vector: {}",
        fit.saturating_sub(1)
    );
    assert!(fit >= 1);
}
