use crate::SessionId;
use bytes::Bytes;
use std::ops::Deref;
use wtransport_proto::datagram::Datagram as H3Datagram;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::ids::QStreamId;

/// An application Datagram.
#[derive(Debug)]
pub struct Datagram {
    payload: Bytes,
    session_id: SessionId,
}

impl Datagram {
    /// Returns the datagram payload.
    #[inline(always)]
    pub fn payload(&self) -> Bytes {
        self.payload.clone()
    }

    /// Reads an HTTP/3 datagram from the payload of a QUIC datagram.
    ///
    /// The payload is copied: `quic_dgram` shares the buffer of the whole UDP datagram it came
    /// in, which would otherwise stay allocated for as long as this datagram is held.
    pub(crate) fn read(quic_dgram: Bytes) -> Result<Self, ErrorCode> {
        let h3dgram = H3Datagram::read(&quic_dgram)?;

        Ok(Self {
            payload: Bytes::copy_from_slice(h3dgram.payload()),
            session_id: h3dgram.qstream_id().into_session_id(),
        })
    }

    /// Encodes `payload` as an HTTP/3 datagram of `session_id`, ready to be sent as the payload
    /// of a QUIC datagram.
    pub(crate) fn encode(session_id: SessionId, payload: &[u8]) -> Bytes {
        let h3dgram = H3Datagram::new(QStreamId::from_session_id(session_id), payload);

        let mut buffer = vec![0; h3dgram.write_size()];
        h3dgram.write(&mut buffer).expect("Preallocated capacity");

        Bytes::from(buffer)
    }

    #[inline(always)]
    pub(crate) fn header_size(session_id: SessionId) -> usize {
        H3Datagram::header_size(QStreamId::from_session_id(session_id))
    }

    /// Returns the associated [`SessionId`].
    #[inline(always)]
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl Deref for Datagram {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_does_not_hold_the_received_buffer() {
        let session_id =
            SessionId::try_from_session_stream(crate::StreamId::new(crate::VarInt::from_u32(4)))
                .unwrap();
        let encoded = Datagram::encode(session_id, b"payload");

        let mut received = vec![0xAB; 1200];
        received[100..100 + encoded.len()].copy_from_slice(&encoded);
        let received = Bytes::from(received);

        let datagram = Datagram::read(received.slice(100..100 + encoded.len())).unwrap();
        assert_eq!(&*datagram, b"payload");
        assert_eq!(datagram.payload(), &b"payload"[..]);
        assert_eq!(datagram.session_id(), session_id);
        assert!(received.is_unique());
    }
}
