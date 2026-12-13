//! Disposable in-memory peers only. These are dependency observations, not server tests.
use imap_codec::{
    CommandCodec,
    decode::{CommandDecodeError, Decoder},
};
use smtp_proto::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[test]
fn smtp_null_path_and_remainder() {
    let mut bytes = b"MAIL FROM:<> SIZE=17\r\nRSET\r\n".iter();
    let Request::Mail { from } = Request::parse(&mut bytes).unwrap() else {
        panic!()
    };
    assert!(from.address.is_empty());
    assert_eq!(from.size, 17);
    assert_eq!(bytes.as_slice(), b"RSET\r\n");
}

#[test]
fn imap_synchronizing_literal() {
    let codec = CommandCodec::default();
    assert!(matches!(
        codec.decode(b"a APPEND INBOX {3}\r\n"),
        Err(CommandDecodeError::LiteralFound { length: 3, .. })
    ));
    assert_eq!(
        codec
            .decode(b"a APPEND INBOX {3}\r\nx\r\n\r\nb NOOP\r\n")
            .unwrap()
            .0,
        b"b NOOP\r\n"
    );
}

#[tokio::test]
async fn relay_mixed_rcpt_and_raw_data() {
    let (stream, mut peer) = duplex(1024);
    let mut client = mail_send::SmtpClient {
        stream,
        timeout: std::time::Duration::from_secs(1),
    };
    for (addr, reply, code) in [
        ("one@mx.test", "250 ok", 250),
        ("two@mx.test", "450 later", 450),
        ("three@mx.test", "550 no", 550),
    ] {
        peer.write_all(format!("{reply}\r\n").as_bytes())
            .await
            .unwrap();
        let actual = match client.rcpt_to(addr, &Default::default()).await {
            Ok(()) => 250,
            Err(mail_send::Error::UnexpectedReply(reply)) => reply.code,
            other => panic!("{other:?}"),
        };
        assert_eq!(actual, code);
        let expected = format!("RCPT TO:<{addr}>\r\n");
        let mut wire = vec![0; expected.len()];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(wire, expected.as_bytes());
    }
    let responder = tokio::spawn(async move {
        let mut cmd = [0; 6];
        peer.read_exact(&mut cmd).await.unwrap();
        assert_eq!(&cmd, b"DATA\r\n");
        peer.write_all(b"354 continue\r\n").await.unwrap();
        let expected = b"Subject: x\r\n\r\n..x\xff\r\n\r\n.\r\n";
        let mut wire = [0; 128];
        peer.read_exact(&mut wire[..expected.len()]).await.unwrap();
        // 0.7.0 appends an extra CRLF to already terminated input.
        assert_eq!(&wire[..expected.len()], expected);
        peer.write_all(b"250 queued\r\n").await.unwrap();
    });
    assert_eq!(
        client
            .data(b"Subject: x\r\n\r\n.x\xff\r\n")
            .await
            .unwrap()
            .code,
        250
    );
    responder.await.unwrap();
}
