//! The stdio transport: a stdin filter in front of the MCP codec and a filter on its errors.
//!
//! `rmcp` 3.13 rejects a `tools/call` whose `arguments`, `inputResponses` or `requestState` is an
//! explicit `null`, which some clients send. [`transport`] reads stdin line by line, gives those
//! members an empty value and hands everything else to the codec byte for byte.
//!
//! A request that `rmcp` cannot parse is answered with the parser's text, which quotes the
//! client's values, card data included. [`transport`] removes that detail from every
//! invalid-params error.

use std::borrow::Cow;

use rmcp::{
    RoleServer,
    model::{ErrorCode, JsonRpcMessage},
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{
        Transport,
        async_rw::{AsyncRwTransport, DEFAULT_MAX_LINE_LENGTH},
    },
};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use tokio::io::{self, AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::error;

/// Bytes in flight between the filter and the codec; a slow server stops the reading.
const PIPE_CAPACITY: usize = 64 * 1024;

/// The server's side of the stdio transport.
///
/// Spawns the task that filters stdin, so it must be called within a Tokio runtime. The task ends,
/// and the codec sees end of input, when stdin closes or fails. A read of stdin may still be in
/// flight afterwards, so the runtime must be shut down without waiting for it.
pub(crate) fn transport() -> impl Transport<RoleServer, Error = io::Error> {
    let (writer, reader) = io::duplex(PIPE_CAPACITY);
    tokio::spawn(pump(BufReader::new(io::stdin()), writer, DEFAULT_MAX_LINE_LENGTH));
    Redacting(AsyncRwTransport::new_server(reader, io::stdout()))
}

/// Removes what an invalid-params error says beyond its message.
struct Redacting<T>(T);

impl<T: Transport<RoleServer>> Transport<RoleServer> for Redacting<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let JsonRpcMessage::Error(message) = &mut item
            && message.error.code == ErrorCode::INVALID_PARAMS
        {
            message.error.data = None;
        }
        self.0.send(item)
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleServer>>> + Send {
        self.0.receive()
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.close()
    }
}

/// Copies `input` to `output`, normalising every line of at most `limit` bytes.
async fn pump<R, W>(mut input: R, mut output: W, limit: usize)
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = LineFilter::new(limit);
    // A failed write means that the server is gone, so there is nobody left to tell.
    if copy(&mut input, &mut output, &mut lines).await.is_ok()
        && lines.finish(&mut output).await.is_ok()
    {
        let _closed = output.shutdown().await;
    }
}

/// Feeds `input` into the filter until it ends. Returns an error if `output` fails.
async fn copy<R, W>(input: &mut R, output: &mut W, lines: &mut LineFilter) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let chunk = match input.fill_buf().await {
            Ok(chunk) => chunk,
            Err(error) => {
                error!(%error, "Reading stdin failed");
                return Ok(());
            }
        };
        if chunk.is_empty() {
            return Ok(());
        }
        let length = chunk.len();
        lines.push(chunk, output).await?;
        input.consume(length);
    }
}

/// The line being read. It never holds more than `limit` bytes.
struct LineFilter {
    line: Vec<u8>,
    limit: usize,
    /// The current line is longer than `limit` and is copied as it arrives, for the codec to
    /// reject.
    oversized: bool,
}

impl LineFilter {
    fn new(limit: usize) -> Self {
        Self { line: Vec::new(), limit, oversized: false }
    }

    async fn push<W>(&mut self, chunk: &[u8], output: &mut W) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        for piece in chunk.split_inclusive(|byte| *byte == b'\n') {
            let (content, ends_line) = match piece.split_last() {
                Some((b'\n', content)) => (content, true),
                _ => (piece, false),
            };
            if !self.oversized && self.line.len().saturating_add(content.len()) > self.limit {
                self.oversized = true;
                output.write_all(&std::mem::take(&mut self.line)).await?;
            }
            if self.oversized {
                output.write_all(piece).await?;
                self.oversized = !ends_line;
                continue;
            }
            self.append(content);
            if ends_line {
                self.finish(output).await?;
                output.write_all(b"\n").await?;
            }
        }
        output.flush().await
    }

    /// Writes out the buffered line, normalised.
    async fn finish<W>(&mut self, output: &mut W) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let line = std::mem::take(&mut self.line);
        output.write_all(&normalize_line(&line)).await
    }

    // `Vec` would double past the limit on its own.
    fn append(&mut self, content: &[u8]) {
        let needed = self.line.len() + content.len();
        if needed > self.line.capacity() {
            let target = needed.max(self.line.capacity().saturating_mul(2)).min(self.limit);
            self.line.reserve_exact(target - self.line.len());
        }
        self.line.extend_from_slice(content);
    }
}

#[derive(Deserialize)]
struct Message<'a> {
    #[serde(borrow)]
    method: Cow<'a, str>,
    #[serde(borrow)]
    params: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallParams<'a> {
    #[serde(borrow, default, deserialize_with = "present")]
    arguments: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "present")]
    input_responses: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "present")]
    request_state: Option<&'a RawValue>,
}

/// Keeps a present `null` apart from an absent member.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}

/// Replaces the `null` members of a `tools/call` that `rmcp` refuses with empty values.
///
/// Only the four bytes of each `null` are replaced. A line that is not a JSON object, repeats one
/// of the members looked at or needs no change is returned as it is.
fn normalize_line(line: &[u8]) -> Cow<'_, [u8]> {
    let Some(nulls) = std::str::from_utf8(line).ok().and_then(refused_nulls) else {
        return Cow::Borrowed(line);
    };
    let mut normalized = Vec::with_capacity(line.len() + nulls.len());
    let mut copied = 0;
    for (start, replacement) in nulls {
        normalized.extend_from_slice(&line[copied..start]);
        normalized.extend_from_slice(replacement);
        copied = start + "null".len();
    }
    normalized.extend_from_slice(&line[copied..]);
    Cow::Owned(normalized)
}

/// Offsets of the `null`s to replace, in order, each with its replacement.
fn refused_nulls(text: &str) -> Option<Vec<(usize, &'static [u8])>> {
    // The literal cannot be escaped, so a line without it needs no parsing.
    if !text.contains("null") {
        return None;
    }
    // The codec skips a byte order mark.
    let json = text.strip_prefix('\u{feff}').unwrap_or(text);
    // The derived types would also accept arrays in place of objects.
    let is_object = |json: &str| json.trim_start().starts_with('{');
    let message: Message<'_> = serde_json::from_str(json).ok().filter(|_| is_object(json))?;
    if message.method != "tools/call" || !is_object(message.params.get()) {
        return None;
    }
    let params: CallParams<'_> = serde_json::from_str(message.params.get()).ok()?;

    let mut nulls: Vec<(usize, &'static [u8])> = [
        (params.arguments, b"{}".as_slice()),
        (params.input_responses, b"{}"),
        (params.request_state, br#""""#),
    ]
    .into_iter()
    .filter_map(|(value, replacement)| {
        let value = value.filter(|value| value.get() == "null")?;
        Some((value.get().as_ptr().addr() - text.as_ptr().addr(), replacement))
    })
    .collect();
    nulls.sort_unstable_by_key(|(start, _)| *start);
    (!nulls.is_empty()).then_some(nulls)
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncRead;

    use super::*;

    fn normalized(line: &str) -> String {
        String::from_utf8(normalize_line(line.as_bytes()).into_owned()).unwrap()
    }

    #[test]
    fn test_refused_nulls_of_a_tool_call_are_replaced_in_place() {
        let line = r#" {"params":{"requestState":null,"name":"t","arguments" : null,"inputResponses":null},"id":1e400,"method":"tools\/call"}"#;

        assert_eq!(
            normalized(line),
            r#" {"params":{"requestState":"","name":"t","arguments" : {},"inputResponses":{}},"id":1e400,"method":"tools\/call"}"#
        );
    }

    #[test]
    fn test_a_byte_order_mark_does_not_shift_the_replacement() {
        let line = "\u{feff}{\"method\":\"tools/call\",\"params\":{\"arguments\":null}}";

        assert_eq!(
            normalized(line),
            "\u{feff}{\"method\":\"tools/call\",\"params\":{\"arguments\":{}}}"
        );
    }

    #[test]
    fn test_other_lines_are_forwarded_byte_for_byte() {
        for line in [
            r#"{"method":"prompts/get","params":{"arguments":null}}"#,
            r#"{"method":"tools/call","params":{"name":"t","arguments":{"a":null}}}"#,
            r#"{"method":"tools/call","params":{"name":"t","_meta":{"arguments":null}}}"#,
            r#"{"method":"tools/call","params":{"name":"t"}}"#,
            r#"{"method":"tools/call","params":null}"#,
            r#"{"method":"tools/call","params":[null]}"#,
            r#"{"method":"tools/call","params":{"arguments":null,"arguments":null}}"#,
            r#"["tools/call",{"arguments":null}]"#,
            r#"{"method":"tools/call","params":{"arguments":null}} x"#,
            "",
        ] {
            assert!(matches!(normalize_line(line.as_bytes()), Cow::Borrowed(_)), "{line}");
        }
        let not_utf8 =
            b"{\"method\":\"tools/call\",\"params\":{\"a\":\"\xff\",\"arguments\":null}}";
        assert!(matches!(normalize_line(not_utf8), Cow::Borrowed(_)));
    }

    #[tokio::test]
    async fn test_buffer_stays_within_the_limit_without_a_newline() {
        const LIMIT: usize = 100_000;
        let mut lines = LineFilter::new(LIMIT);
        let mut output = io::sink();
        let chunk = vec![b'a'; 8 * 1024 + 1];

        for _ in 0..4_000 {
            lines.push(&chunk, &mut output).await.unwrap();
            assert!(lines.line.capacity() <= LIMIT, "{}", lines.line.capacity());
        }
    }

    #[tokio::test]
    async fn test_pump_normalises_lines_up_to_the_limit_and_copies_longer_ones() {
        let call = r#"{"method":"tools/call","params":{"arguments":null}}"#;
        let fixed = r#"{"method":"tools/call","params":{"arguments":{}}}"#;
        let longer = format!("{call} ");
        // The last line has no newline.
        let input = format!("{call}\n{longer}\nx\n{call}");

        let mut output = Vec::new();
        // Reads of three bytes split every line.
        pump(BufReader::with_capacity(3, input.as_bytes()), &mut output, call.len()).await;

        let expected = format!("{fixed}\n{longer}\nx\n{fixed}");
        assert_eq!(String::from_utf8(output).unwrap(), expected);
    }

    #[tokio::test]
    async fn test_pump_ends_the_output_when_the_input_fails() {
        struct Failing;
        impl AsyncRead for Failing {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::Error::other("broken")))
            }
        }
        let (writer, mut reader) = io::duplex(16);

        pump(BufReader::new(Failing), writer, 16).await;

        let mut rest = Vec::new();
        assert_eq!(io::AsyncReadExt::read_to_end(&mut reader, &mut rest).await.unwrap(), 0);
    }
}
