use std::io;

use socksaddr::SocksAddr;
use tokio_util::bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums)]
pub enum Event {
    Open { sid: u16, target: SocksAddr },
    Data { sid: u16, data: Bytes },
    Eof { sid: u16 },
    Reset { sid: u16 },
    Reject { sid: u16 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, variant_size_differences)]
pub enum Frame {
    Data { sid: u16, data: Bytes },
    Eof { sid: u16 },
    Reset { sid: u16 },
}

#[derive(Debug, Default)]
pub struct Codec {
    pending: Option<Event>,
}

impl Decoder for Codec {
    type Item = Event;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Event>> {
        if let Some(event) = self.pending.take() {
            return Ok(Some(event));
        }
        loop {
            let Some((&meta_len, rest)) = src.split_first_chunk() else {
                return Ok(None);
            };
            let meta_len = usize::from(u16::from_be_bytes(meta_len));
            if meta_len > 512 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mux.cool metadata length",
                ));
            }
            let Some((meta, rest)) = rest.split_at_checked(meta_len) else {
                return Ok(None);
            };
            let Some((&[sid_0, sid_1, status, option], target)) = meta.split_first_chunk() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mux.cool metadata",
                ));
            };
            if !matches!(status, 1..=4) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mux.cool status",
                ));
            }
            let (data, rest) = if option & 1 == 0 {
                (&[][..], rest)
            } else {
                let Some((&data_len, rest)) = rest.split_first_chunk() else {
                    return Ok(None);
                };
                let Some(payload) =
                    rest.split_at_checked(usize::from(u16::from_be_bytes(data_len)))
                else {
                    return Ok(None);
                };
                payload
            };
            let sid = u16::from_be_bytes([sid_0, sid_1]);
            let event = match status {
                1 => {
                    let Some((&network, address)) = target.split_first() else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid mux.cool new frame",
                        ));
                    };
                    let (target, _) = SocksAddr::parse_xray(address).map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid mux.cool target: {err}"),
                        )
                    })?;
                    match network {
                        1 if sid != 0 => {
                            self.pending = (!data.is_empty()).then(|| Event::Data {
                                sid,
                                data: Bytes::copy_from_slice(data),
                            });
                            Some(Event::Open { sid, target })
                        }
                        1 | 2 => Some(Event::Reject { sid }),
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid mux.cool network",
                            ));
                        }
                    }
                }
                2 if target.first() == Some(&2) => Some(Event::Reject { sid }),
                2 => (!data.is_empty()).then(|| Event::Data {
                    sid,
                    data: Bytes::copy_from_slice(data),
                }),
                3 if option & 2 == 0 => Some(Event::Eof { sid }),
                3 => Some(Event::Reset { sid }),
                _ => None,
            };
            src.advance(src.len() - rest.len());
            if event.is_some() {
                return Ok(event);
            }
        }
    }
}

impl Encoder<Frame> for Codec {
    type Error = io::Error;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> io::Result<()> {
        match frame {
            Frame::Data { sid, data } => {
                for chunk in data.chunks(u16::MAX.into()) {
                    dst.reserve(8 + chunk.len());
                    dst.put_u16(4);
                    dst.put_u16(sid);
                    dst.put_slice(&[2, 1]);
                    dst.put_u16(chunk.len() as u16);
                    dst.put_slice(chunk);
                }
            }
            Frame::Eof { sid } => {
                dst.put_u16(4);
                dst.put_u16(sid);
                dst.put_slice(&[3, 0]);
            }
            Frame::Reset { sid } => {
                dst.put_u16(4);
                dst.put_u16(sid);
                dst.put_slice(&[3, 2]);
            }
        }
        Ok(())
    }
}
