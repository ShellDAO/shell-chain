use std::{
    future::Future,
    pin::pin,
    task::{ready, Poll},
    time::Duration,
};

use async_std::future::timeout;
use futures::{
    future::{maybe_done, poll_fn},
    AsyncReadExt, AsyncWriteExt, StreamExt,
};
use libp2p_core::{
    muxing::StreamMuxerExt,
    transport::{memory::MemoryTransport, DialOpts, ListenerId, PortUse},
    upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade},
    Endpoint, Transport, UpgradeInfo,
};
use libp2p_yamux::{Config, Stream};

// The upstream test harness is workspace-only. Exercise both roles on one in-memory connection.
async fn both_directions<S, R>(send: impl Fn(Stream) -> S, receive: impl Fn(Stream) -> R)
where
    S: Future<Output = ()>,
    R: Future<Output = ()>,
{
    let mut transport = MemoryTransport::default().boxed();
    transport
        .listen_on(ListenerId::next(), "/memory/0".parse().unwrap())
        .unwrap();
    let addr = transport
        .select_next_some()
        .await
        .into_new_address()
        .unwrap();
    let opts = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let client = transport.dial(addr, opts).unwrap().await.unwrap();
    let (incoming, _) = transport.select_next_some().await.into_incoming().unwrap();
    let server = incoming.await.unwrap();

    let protocol = Config::default().protocol_info().next().unwrap();
    let mut dialer = Config::default()
        .upgrade_inbound(server, protocol)
        .await
        .unwrap();
    let mut listener = Config::default()
        .upgrade_outbound(client, protocol)
        .await
        .unwrap();

    for _ in 0..2 {
        timeout(Duration::from_secs(10), async {
            let stream = poll_fn(|cx| dialer.poll_outbound_unpin(cx)).await.unwrap();
            let mut sender = pin!(maybe_done(send(stream)));
            let mut receiver = None;

            // Yamux opens streams lazily. Drive both muxers even after one peer finishes.
            poll_fn(|cx| {
                for muxer in [&mut dialer, &mut listener] {
                    while let Poll::Ready(event) = muxer.poll_unpin(cx) {
                        event.unwrap();
                    }
                }
                let sent = sender.as_mut().poll(cx);
                if receiver.is_none() {
                    let stream = ready!(listener.poll_inbound_unpin(cx)).unwrap();
                    receiver = Some(Box::pin(maybe_done(receive(stream))));
                }
                ready!(receiver.as_mut().unwrap().as_mut().poll(cx));
                sent
            })
            .await;
        })
        .await
        .expect("Yamux exchange timed out");
        std::mem::swap(&mut dialer, &mut listener);
    }
}

#[async_std::test]
async fn close_implies_flush() {
    both_directions(
        |mut stream| async move {
            stream.write_all(b"PING").await.unwrap();
            stream.close().await.unwrap();
        },
        |mut stream| async move {
            let mut message = Vec::new();
            stream.read_to_end(&mut message).await.unwrap();
            assert_eq!(message, b"PING");
        },
    )
    .await;
}

#[async_std::test]
async fn read_after_close() {
    both_directions(
        |mut stream| async move {
            stream.write_all(b"PING").await.unwrap();
            stream.close().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"PONG");
        },
        |mut stream| async move {
            // Wait for the peer's write half to close before sending the reply.
            let mut message = Vec::new();
            stream.read_to_end(&mut message).await.unwrap();
            assert_eq!(message, b"PING");
            stream.write_all(b"PONG").await.unwrap();
            stream.close().await.unwrap();
        },
    )
    .await;
}
