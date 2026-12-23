use std::io::{Read, Write};
use std::time::Duration;
pub fn exercise(addr: std::net::SocketAddr) {
    let timeout = Duration::from_secs(3);
    let mut client = std::net::TcpStream::connect_timeout(&addr, timeout).unwrap();
    client.set_read_timeout(Some(timeout)).unwrap();
    client.set_write_timeout(Some(timeout)).unwrap();
    client.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut buf = [0];
        client.read_exact(&mut buf).unwrap();
        head.push(buf[0]);
        assert!(head.len() < 4096)
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    for byte in b"abc" {
        client
            .write_all(&[0x81, 0x81, 1, 2, 3, 4, *byte ^ 1])
            .unwrap();
        let mut response = [0; 3];
        client.read_exact(&mut response).unwrap();
        assert_eq!(response, [0x81, 1, *byte]);
    }
}
