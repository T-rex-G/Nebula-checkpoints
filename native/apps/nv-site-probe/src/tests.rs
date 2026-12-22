//! Who the prober answers, and what the approval and the bounds stop before
//! anything is read. The sites are the lab's (`site::tests`).

use super::*;

use serde_json::{Value, json};

use crate::site::tests::{
    HOST, Outcome, Papers, Serves, addressed, ask, heard, one_site, resolver,
};
use nv_authority::clock::rfc3339_micros;
use nv_authority::public_read::Read;

const SECRET: &str = "a-secret-of-the-lab-of-32-letters";
const DURING: &str = "2027-01-05T10:00:00Z";

fn at(text: &str) -> Instant {
    Instant::from_micros(rfc3339_micros(text).unwrap_or_default())
}

fn approval(change: Value) -> Result<Approval, serde_json::Error> {
    let mut stated = json!({
        "version": 1,
        "origin": "https://genesis.nebulavisory.com",
        "targets": [HOST],
        "purposes": ["control_proof", "security_headers"],
        "notBefore": "2027-01-04T00:00:00Z",
        "notAfter": "2027-01-11T00:00:00Z",
        "dailyReads": 2,
        "approvedBy": "The lab",
        "reference": "this test"
    });
    if let (Some(all), Value::Object(changed)) = (stated.as_object_mut(), change) {
        all.extend(changed);
    }
    serde_json::from_value(stated)
}

fn served() -> Serves {
    Serves::Bytes(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec())
}

#[tokio::test]
async fn nothing_is_read_that_the_approval_does_not_name() -> Outcome {
    let papers = Papers::made()?;
    let (reader, heard_by) = one_site(&papers, "good", served()).await?;
    let prober = Prober::new(reader, approval(json!({}))?, SECRET);
    let refused = Reply::Unavailable(Failure::NotApproved);
    let of = |host: &str, read| Ask {
        host: host.to_owned(),
        read,
    };
    for (ask, when) in [
        (of("shop.com", Read::Page), DURING),
        (of("other.www.shop.com", Read::Page), DURING),
        (of(HOST, Read::Certificate), DURING),
        (of(HOST, Read::Spf), DURING),
        (of(HOST, Read::Page), "2027-01-03T23:59:59Z"),
        (of(HOST, Read::Page), "2027-01-11T00:00:00Z"),
    ] {
        assert_eq!(
            prober.answer(&ask, at(when)).await,
            refused,
            "{ask:?} {when}"
        );
    }
    assert_eq!(heard(&heard_by).len(), 0);
    // The same process, asked again once the approval has ended.
    let page = of(HOST, Read::Page);
    let read = |reply: Reply| matches!(reply, Reply::Page { status: 200, .. });
    assert!(read(prober.answer(&page, at("2027-01-10T23:59:59Z")).await));
    assert_eq!(
        prober.answer(&page, at("2027-01-11T00:00:00Z")).await,
        refused
    );
    assert_eq!(heard(&heard_by).len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_days_reads_are_the_approvals() -> Outcome {
    let papers = Papers::made()?;
    let (reader, heard_by) = one_site(&papers, "good", served()).await?;
    let prober = Prober::new(reader, approval(json!({}))?, SECRET);
    let page = ask(Read::Page);
    let mut ended = Vec::new();
    for when in [
        DURING,
        "2027-01-05T23:59:59Z",
        "2027-01-05T23:59:59Z",
        "2027-01-06T00:00:00Z",
    ] {
        let reply = prober.answer(&page, at(when)).await;
        ended.push(reply == Reply::Unavailable(Failure::Budget));
    }
    assert_eq!(ended, [false, false, true, false], "two a day, by the day");
    assert_eq!(heard(&heard_by).len(), 3);
    Ok(())
}

/// A site that says nothing is let go at the deadline, and while as many are
/// read as may be, another is refused rather than kept waiting.
#[tokio::test]
async fn reads_end_in_time_and_are_only_so_many() -> Outcome {
    let papers = Papers::made()?;
    let (reader, _) = one_site(&papers, "good", Serves::Nothing).await?;
    let prober = Arc::new(Prober::new(
        reader,
        approval(json!({ "dailyReads": 1000 }))?,
        SECRET,
    ));
    let began = std::time::Instant::now();
    let mut reads = tokio::task::JoinSet::new();
    for _ in 0..=PLACES {
        let prober = Arc::clone(&prober);
        reads.spawn(async move { prober.answer(&ask(Read::Page), at(DURING)).await });
    }
    let ended = reads.join_all().await;
    let count = |failure| {
        ended
            .iter()
            .filter(|reply| **reply == Reply::Unavailable(failure))
            .count()
    };
    assert_eq!((count(Failure::Timeout), count(Failure::Busy)), (PLACES, 1));
    let took = began.elapsed();
    assert!(took >= DEADLINE && took < DEADLINE * 2, "{took:?}");
    Ok(())
}

#[tokio::test]
async fn only_the_plane_is_answered_and_only_what_may_be_asked() -> Outcome {
    let papers = Papers::made()?;
    let (nobody, questions) = resolver(addressed(&[])).await?;
    let reader = Reader::new(nobody, papers.roots()?).ok_or("no reader")?;
    let approval = approval(
        json!({ "notBefore": "2026-01-01T00:00:00Z", "notAfter": "2026-01-02T00:00:00Z" }),
    )?;
    let prober = Arc::new(Prober::new(reader, approval, SECRET));
    let sent = |secret: Option<&'static str>, body: Value| {
        let prober = Arc::clone(&prober);
        async move {
            let (mut headers, body) = (HeaderMap::new(), body.to_string());
            let sealed = secret.and_then(|by| seal(by, Sealed::Ask, "once", body.as_bytes()));
            if let Some(sealed) = sealed.and_then(|by| format!("once.{by}").parse().ok()) {
                headers.insert(SEAL_HEADER, sealed);
            }
            let answer = read(State(prober), headers, Bytes::from(body)).await;
            let status = answer.status();
            let claimed = answer.headers().get(SEAL_HEADER).cloned();
            let body = axum::body::to_bytes(answer.into_body(), 4_096).await;
            let sealed = claimed.zip(body.ok()).is_some_and(|(claimed, body)| {
                let claimed = claimed.to_str().unwrap_or_default();
                is_sealed(SECRET, Sealed::Answer, "once", &body, claimed)
            });
            (sealed, status)
        }
    };
    let page = json!({ "host": HOST, "read": "page" });
    for wrong in [None, Some(""), Some("a-secret-of-the-lab-of-32-letterz")] {
        assert_eq!(
            sent(wrong, page.clone()).await,
            (false, StatusCode::UNAUTHORIZED)
        );
    }
    // Sealed for another body, or not the shape of a seal.
    let elsewhere = seal(SECRET, Sealed::Ask, "once", b"{}").unwrap_or_default();
    for forged in [format!("once.{elsewhere}"), elsewhere, "once.".to_owned()] {
        let mut headers = HeaderMap::new();
        headers.insert(SEAL_HEADER, forged.parse()?);
        let body = Bytes::from(page.to_string());
        let answer = read(State(Arc::clone(&prober)), headers, body).await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{forged}");
    }
    for refused in [
        json!({}),
        json!({ "host": "127.0.0.1", "read": "page" }),
        json!({ "host": HOST, "read": "page", "url": "http://10.0.0.1/" }),
        json!({ "host": HOST, "read": { "get": "/admin" } }),
    ] {
        assert_eq!(
            sent(Some(SECRET), refused).await,
            (false, StatusCode::BAD_REQUEST)
        );
    }
    // Asked properly, under an approval that has ended: an answer, sealed, and no read.
    assert_eq!(sent(Some(SECRET), page).await, (true, StatusCode::OK));
    assert_eq!(questions.load(std::sync::atomic::Ordering::SeqCst), 0);
    Ok(())
}
