// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! A minimal local HTTP/1.1 server, used to record the traffic between etebase and a real server
//! and to replay it without one.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use etebase::utils::{from_base64, to_base64};

#[derive(Clone, Debug, PartialEq)]
pub struct Exchange {
    pub method: String,
    pub path: String,
    pub auth: String,
    pub body: Vec<u8>,
    pub status: u16,
    pub response: Vec<u8>,
}

impl Exchange {
    pub fn to_line(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.method,
            self.path,
            encode(self.auth.as_bytes()),
            encode(&self.body),
            self.status,
            encode(&self.response)
        )
    }

    pub fn from_fields(fields: &[&str]) -> Self {
        match fields {
            [method, path, auth, body, status, response] => Self {
                method: method.to_string(),
                path: path.to_string(),
                auth: String::from_utf8(decode(auth)).unwrap(),
                body: decode(body),
                status: status.parse().unwrap(),
                response: decode(response),
            },
            _ => panic!("Bad exchange: {:?}", fields),
        }
    }
}

/// Base64 that can't be empty, so that it can be split on whitespace
pub fn encode(buf: &[u8]) -> String {
    if buf.is_empty() {
        ".".to_owned()
    } else {
        to_base64(buf).unwrap()
    }
}

pub fn decode(s: &str) -> Vec<u8> {
    if s == "." {
        vec![]
    } else {
        from_base64(s).unwrap()
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn read_head(reader: &mut impl BufRead) -> Option<(String, Vec<(String, String)>)> {
    let mut first = String::new();
    if reader.read_line(&mut first).ok()? == 0 {
        return None;
    }
    let mut headers = vec![];
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (key, value) = line.split_once(':')?;
        headers.push((key.trim().to_owned(), value.trim().to_owned()));
    }
    Some((first.trim_end().to_owned(), headers))
}

fn content_length(headers: &[(String, String)]) -> usize {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.parse().unwrap())
}

fn read_request(reader: &mut impl BufRead) -> Option<Request> {
    let (first, headers) = read_head(reader)?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut body = vec![0; content_length(&headers)];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

fn write_response(stream: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} Status\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\n\r\n",
        status,
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

/// Serve on a local port and return the server's URL
fn serve<F>(handler: F) -> String
where
    F: Fn(&Request) -> (u16, Vec<u8>) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let handler = Arc::clone(&handler);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                while let Some(request) = read_request(&mut reader) {
                    let (status, body) = handler(&request);
                    if write_response(&mut stream, status, &body).is_err() {
                        break;
                    }
                }
            });
        }
    });
    url
}

/// Send a request to `upstream` (host:port), returning the status and the body
fn forward(upstream: &str, request: &Request) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(upstream).unwrap();
    write!(
        stream,
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        request.method, request.path, upstream
    )
    .unwrap();
    for (key, value) in &request.headers {
        if !["host", "connection", "content-length"].contains(&key.to_ascii_lowercase().as_str()) {
            write!(stream, "{}: {}\r\n", key, value).unwrap();
        }
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        request.body.len()
    )
    .unwrap();
    stream.write_all(&request.body).unwrap();

    let mut reader = BufReader::new(stream);
    let (first, headers) = read_head(&mut reader).unwrap();
    let status = first.split(' ').nth(1).unwrap().parse().unwrap();
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    let mut body = vec![];
    if chunked {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size).unwrap();
            let size = usize::from_str_radix(size.trim(), 16).unwrap();
            let mut chunk = vec![0; size + 2];
            reader.read_exact(&mut chunk).unwrap();
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    } else if headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("content-length"))
    {
        body = vec![0; content_length(&headers)];
        reader.read_exact(&mut body).unwrap();
    } else {
        reader.read_to_end(&mut body).unwrap();
    }
    (status, body)
}

/// A proxy to a real server that records the exchanges while `recording` is set
pub struct Recorder {
    pub url: String,
    pub recording: Arc<Mutex<bool>>,
    pub exchanges: Arc<Mutex<Vec<Exchange>>>,
}

impl Recorder {
    pub fn new(upstream: &str) -> Self {
        let upstream = upstream.to_owned();
        let recording = Arc::new(Mutex::new(false));
        let exchanges = Arc::new(Mutex::new(vec![]));
        let url = {
            let recording = Arc::clone(&recording);
            let exchanges = Arc::clone(&exchanges);
            serve(move |request| {
                let (status, response) = forward(&upstream, request);
                if *recording.lock().unwrap() {
                    exchanges.lock().unwrap().push(Exchange {
                        method: request.method.clone(),
                        path: request.path.clone(),
                        auth: request.header("authorization").unwrap_or("").to_owned(),
                        body: request.body.clone(),
                        status,
                        response: response.clone(),
                    });
                }
                (status, response)
            })
        };
        Self {
            url,
            recording,
            exchanges,
        }
    }
}

/// Serves recorded exchanges. A request has to match one exactly, except for accepting an
/// invitation, whose body is freshly encrypted. Each exchange is served once, in order.
pub fn replay(exchanges: &[Exchange]) -> String {
    let remaining = Mutex::new(exchanges.to_vec());
    serve(move |request| {
        let auth = request.header("authorization").unwrap_or("");
        let mut remaining = remaining.lock().unwrap();
        let same_request =
            |x: &Exchange| x.method == request.method && x.path == request.path && x.auth == auth;
        let index = remaining
            .iter()
            .position(|x| same_request(x) && x.body == request.body)
            .or_else(|| {
                if request.path.ends_with("/accept/") {
                    remaining.iter().position(same_request)
                } else {
                    None
                }
            });
        match index {
            Some(index) => {
                let exchange = remaining.remove(index);
                (exchange.status, exchange.response)
            }
            None => (
                500,
                format!(
                    "No recorded exchange for {} {} with body {}",
                    request.method,
                    request.path,
                    encode(&request.body)
                )
                .into_bytes(),
            ),
        }
    })
}
