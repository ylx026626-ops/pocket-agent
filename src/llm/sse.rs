//! SSE is framed on bytes. Only a line crossing a read boundary needs a copy.
use super::*;

const MAX_LINE: usize = 256 * 1024;
const MAX_EVENT: usize = 512 * 1024;

#[derive(Default)]
struct Buffer {
    bytes: Vec<u8>,
    permit: Option<MemoryPermit>,
}

impl Buffer {
    fn append(&mut self, value: &[u8], cap: usize, memory: &Arc<MemoryBudget>) -> Result<()> {
        let len = self
            .bytes
            .len()
            .checked_add(value.len())
            .filter(|&n| n <= cap)
            .ok_or(PocketError::Limit("SSE buffer"))?;
        if len > self.bytes.capacity() {
            let next = len.next_power_of_two().clamp(128, cap);
            let permit = memory.reserve(next)?;
            self.bytes.reserve_exact(next - self.bytes.len());
            self.permit = Some(permit);
        }
        self.bytes.extend_from_slice(value);
        Ok(())
    }
}

#[derive(Default)]
struct Event {
    name: Buffer,
    data: Buffer,
    first_seen: bool,
    has_data: bool,
    size: usize,
}

type Dispatch<'a> = dyn FnMut(&str, &[u8]) -> Result<()> + 'a;

fn utf8(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| PocketError::Protocol("invalid SSE UTF-8"))
}

impl Event {
    fn line(
        &mut self,
        bytes: &[u8],
        memory: &Arc<MemoryBudget>,
        send: &mut Dispatch<'_>,
    ) -> Result<()> {
        let mut line = utf8(bytes)?;
        if !self.first_seen {
            self.first_seen = true;
            line = line.strip_prefix('\u{feff}').unwrap_or(line);
        }
        if line.is_empty() {
            if self.has_data {
                send(utf8(&self.name.bytes)?, &self.data.bytes)?;
            }
            self.data.bytes.clear();
            self.name.bytes.clear();
            self.has_data = false;
            self.size = 0;
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        self.size += line.len() + 1;
        if self.size > MAX_EVENT {
            return Err(PocketError::Limit("SSE event"));
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value).as_bytes();
        match field {
            "event" => {
                self.name.bytes.clear();
                self.name.append(value, MAX_LINE, memory)?;
            }
            "data" => {
                if self.has_data {
                    self.data.append(b"\n", MAX_EVENT, memory)?;
                }
                self.has_data = true;
                self.data.append(value, MAX_EVENT, memory)?;
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) struct Decoder<'a> {
    memory: &'a Arc<MemoryBudget>,
    split: Buffer,
    pending_cr: bool,
    event: Event,
}

impl<'a> Decoder<'a> {
    pub(super) fn new(memory: &'a Arc<MemoryBudget>) -> Self {
        Self {
            memory,
            split: Buffer::default(),
            pending_cr: false,
            event: Event::default(),
        }
    }

    pub(super) fn feed(&mut self, mut bytes: &[u8], send: &mut Dispatch<'_>) -> Result<()> {
        while !bytes.is_empty() {
            if std::mem::take(&mut self.pending_cr) && bytes[0] == b'\n' {
                bytes = &bytes[1..];
                continue;
            }
            let Some(n) = bytes.iter().position(|&b| b == b'\r' || b == b'\n') else {
                return self.split.append(bytes, MAX_LINE, self.memory);
            };
            if n > MAX_LINE {
                return Err(PocketError::Limit("SSE line"));
            }
            if self.split.bytes.is_empty() {
                self.event.line(&bytes[..n], self.memory, send)?;
            } else {
                self.split.append(&bytes[..n], MAX_LINE, self.memory)?;
                self.event.line(&self.split.bytes, self.memory, send)?;
                self.split.bytes.clear();
            }
            self.pending_cr = bytes[n] == b'\r';
            bytes = &bytes[n + 1..];
        }
        Ok(())
    }

    // Flush the last line for validation. EOF is not an implicit blank event
    // separator and cannot turn an interrupted tool stream into a completion.
    pub(super) fn finish(mut self) -> Result<()> {
        if !self.split.bytes.is_empty() {
            self.event
                .line(&self.split.bytes, self.memory, &mut |_, _| Err(invalid()))?;
        }
        if self.event.has_data || !self.event.name.bytes.is_empty() {
            return Err(PocketError::Protocol("unterminated SSE event"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_boundary_preserves_bom_crlf_utf8_and_multiline_data() {
        let bytes =
            "\u{feff}:hello\revent: text\r\ndata:  汉🙂\r\ndata: a:b\r\n\r\ndata:two\r\r:tail"
                .as_bytes();
        for step in 1..=bytes.len() {
            let memory = Arc::new(MemoryBudget::new(4096));
            let mut sse = Decoder::new(&memory);
            let mut events = Vec::new();
            for chunk in bytes.chunks(step) {
                sse.feed(chunk, &mut |e, d| {
                    events.push((e.to_owned(), utf8(d)?.to_owned()));
                    Ok(())
                })
                .unwrap();
            }
            sse.finish().unwrap();
            assert_eq!(
                events,
                [
                    ("text".into(), " 汉🙂\na:b".into()),
                    ("".into(), "two".into())
                ]
            );
            assert_eq!(memory.used(), 0);
        }
    }

    #[test]
    fn cr_then_lf_does_not_dispatch_and_eof_cannot_publish_a_fragment() {
        let m = Arc::new(MemoryBudget::new(1024));
        let mut d = Decoder::new(&m);
        d.feed(b"data:a\r", &mut |_, _| panic!()).unwrap();
        d.feed(b"\n", &mut |_, _| panic!()).unwrap();
        assert!(d.finish().is_err());
        let mut d = Decoder::new(&m);
        d.feed(b"data:\xf0", &mut |_, _| panic!()).unwrap();
        assert!(d.finish().is_err());
    }

    #[test]
    fn limits_and_admission_precede_growth() {
        let m = Arc::new(MemoryBudget::new(MAX_LIVE_BYTES));
        let mut d = Decoder::new(&m);
        let mut line = vec![b'a'; MAX_LINE];
        d.feed(&line, &mut |_, _| Ok(())).unwrap();
        assert!(d.feed(b"x\n", &mut |_, _| Ok(())).is_err());
        let mut d = Decoder::new(&m);
        line[..5].copy_from_slice(b"data:");
        line.push(b'\n');
        d.feed(&line, &mut |_, _| Ok(())).unwrap();
        assert!(d.feed(&line, &mut |_, _| Ok(())).is_err());
        let tiny = Arc::new(MemoryBudget::new(10));
        assert!(Decoder::new(&tiny)
            .feed(b"data: split", &mut |_, _| Ok(()))
            .is_err());
    }
}
