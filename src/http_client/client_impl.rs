use serde::{de::IgnoredAny, Deserialize};

use crate::error::{Error, Result};

/// A trait for implementing a custom [network client](crate::Client)
pub trait ClientImplementation {
    /// Makes a GET request
    fn get(&self, url: &str, auth_token: Option<&str>) -> Response;
    /// Makes a POST request
    fn post(&self, url: &str, auth_token: Option<&str>, body: Vec<u8>) -> Response;
    /// Makes a PUT request
    fn put(&self, url: &str, auth_token: Option<&str>, body: Vec<u8>) -> Response;
    /// Makes a PATCH request
    fn patch(&self, url: &str, auth_token: Option<&str>, body: Vec<u8>) -> Response;
    /// Makes a DELETE request
    fn delete(&self, url: &str, auth_token: Option<&str>) -> Response;
}

/// An network response as returned from [network clients](ClientImplementation)
#[derive(Clone)]
pub struct Response {
    bytes: Vec<u8>,
    status: u16,
    err: Option<Error>,
}

impl Response {
    /// Creates a new valid response object
    ///
    /// # Arguments:
    /// * `bytes` - the raw response body
    /// * `status` - the response status code
    pub fn new(bytes: Vec<u8>, status: u16) -> Self {
        Self {
            bytes,
            status,
            err: None,
        }
    }

    /// Creates a new error response object
    ///
    /// # Arguments:
    /// * `err` - the associated [`Error`]
    pub fn new_err(err: Error) -> Self {
        Self {
            bytes: vec![],
            status: 0,
            err: Some(err),
        }
    }

    /// Reset the response object to a valid state as if it was created with [`new`](Self::new)
    ///
    /// # Arguments:
    /// * `bytes` - the raw response body
    /// * `status` - the response status code
    pub fn reset_ok(&mut self, bytes: Vec<u8>, status: u16) {
        self.bytes = bytes;
        self.status = status;
        self.err = None;
    }

    /// Reset the response object to an state as if it was created with [`new_err`](Self::new_err)
    ///
    /// # Arguments:
    /// * `err` - the associated [`Error`]
    pub fn reset_err(&mut self, err: Error) {
        self.err = Some(err);
    }

    /// Get the response body as bytes
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the response status code
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Returns [`Ok`] for valid responses and an [`Error`] object on error
    pub fn error_for_status(&self) -> Result<()> {
        if self.status >= 200 && self.status < 300 {
            return Ok(());
        }

        let status = self.status;
        let (code, message) = match rmp_serde::from_slice::<ErrorResponse>(self.bytes()) {
            Ok(content) => (content.code().map(str::to_string), content.message()),
            Err(_) if self.bytes().is_empty() => (None, None),
            Err(_) => (None, Some(undecodable_body_message(status, self.bytes()))),
        };
        // Fall back to the error code if there is nothing better
        let message_or = |default: &str| {
            message
                .clone()
                .or_else(|| code.clone())
                .unwrap_or_else(|| default.to_string())
        };

        Err(match status {
            // FIXME: Use the detail too
            300..=399 => Error::NotFound("Got a redirect - should never happen".to_string()),
            401 => Error::Unauthorized(message_or("Unauthorized")),
            403 => Error::PermissionDenied(message_or("PermissionDenied")),
            404 => Error::NotFound(message_or("NotFound")),
            409 => Error::Conflict(message_or("Conflict")),
            502..=504 => Error::TemporaryServerError(message_or("Temporary server error")),
            500..=501 | 505..=599 => Error::ServerError(message_or("Server error")),
            // 422 (request validation failed) intentionally stays here: it means the request we
            // sent was malformed, which no other variant describes.
            status => {
                let mut ret = format!("HTTP error {}!", status);
                if let Some(code) = code {
                    ret.push_str(&format!(" Code: '{}'.", code));
                }
                ret.push(' ');
                ret.push_str(message.as_deref().unwrap_or("No details provided."));
                Error::Http(ret)
            }
        })
    }

    #[deprecated(since = "0.5.1", note = "please use `into_result` instead")]
    #[allow(clippy::wrong_self_convention)]
    pub fn as_result(self) -> Result<Self> {
        self.into_result()
    }

    /// Converts the object to a [`Result`]
    pub fn into_result(self) -> Result<Self> {
        match self.err {
            Some(err) => Err(err),
            None => Ok(self),
        }
    }
}

/// Maximum number of bytes of an undecodable error body to include in the error message
const BODY_SNIPPET_LEN: usize = 200;
/// Maximum number of (validation or field) errors to list per level in an error message
const MAX_LISTED_ERRORS: usize = 10;

fn undecodable_body_message(status: u16, body: &[u8]) -> String {
    let snippet = String::from_utf8_lossy(&body[..body.len().min(BODY_SNIPPET_LEN)]);
    let ellipsis = if body.len() > BODY_SNIPPET_LEN {
        "..."
    } else {
        ""
    };
    format!(
        "Failed to decode error response (HTTP {}): {:?}{}",
        status, snippet, ellipsis
    )
}

/// Wraps a value so that a value of an unexpected shape is skipped rather than failing the
/// decoding of the whole error body.
#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Value(T),
    Other(IgnoredAny),
}

impl<T> Lenient<T> {
    fn get(&self) -> Option<&T> {
        match self {
            Lenient::Value(x) => Some(x),
            Lenient::Other(_) => None,
        }
    }
}

type LenientStr = Option<Lenient<String>>;

fn lenient_str(x: &LenientStr) -> Option<&str> {
    x.as_ref().and_then(Lenient::get).map(String::as_str)
}

/// The error body returned by the server. All fields are optional and lenient.
#[derive(Deserialize)]
struct ErrorResponse {
    code: LenientStr,
    detail: Option<Detail>,
    errors: Option<Lenient<Vec<Lenient<FieldError>>>>,
}

/// `detail` is a string for errors raised by Etebase itself, and a list of validation errors for
/// FastAPI request validation failures (HTTP 422).
#[derive(Deserialize)]
#[serde(untagged)]
enum Detail {
    Text(String),
    Validation(Vec<Lenient<ValidationError>>),
    Other(IgnoredAny),
}

/// A FastAPI (pydantic) request validation error
#[derive(Deserialize)]
struct ValidationError {
    loc: Option<Lenient<Vec<LocPart>>>,
    msg: LenientStr,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LocPart {
    Str(String),
    Int(i64),
    Other(IgnoredAny),
}

/// A per-field error as returned by Etebase (e.g. in conflicts), possibly with nested errors
#[derive(Deserialize)]
struct FieldError {
    field: LenientStr,
    code: LenientStr,
    detail: LenientStr,
    errors: Option<Lenient<Vec<Lenient<FieldError>>>>,
}

fn lenient_list<T>(x: &Option<Lenient<Vec<Lenient<T>>>>) -> Vec<&T> {
    x.as_ref()
        .and_then(Lenient::get)
        .map(|list| list.iter().filter_map(Lenient::get).collect())
        .unwrap_or_default()
}

fn join_limited(parts: Vec<String>, sep: &str) -> String {
    let total = parts.len();
    let mut ret = parts
        .into_iter()
        .take(MAX_LISTED_ERRORS)
        .collect::<Vec<_>>()
        .join(sep);
    if total > MAX_LISTED_ERRORS {
        ret.push_str(&format!(
            "{}... and {} more",
            sep,
            total - MAX_LISTED_ERRORS
        ));
    }
    ret
}

impl ValidationError {
    fn describe(&self) -> String {
        let loc = self
            .loc
            .as_ref()
            .and_then(Lenient::get)
            .map(|loc| {
                loc.iter()
                    .filter_map(|part| match part {
                        LocPart::Str(s) => Some(s.clone()),
                        LocPart::Int(i) => Some(i.to_string()),
                        LocPart::Other(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .filter(|loc| !loc.is_empty());
        let msg = lenient_str(&self.msg).unwrap_or("invalid");
        match loc {
            Some(loc) => format!("{}: {}", loc, msg),
            None => msg.to_string(),
        }
    }
}

impl FieldError {
    fn describe(&self) -> String {
        let mut ret = String::new();
        if let Some(field) = lenient_str(&self.field) {
            ret.push_str(field);
            ret.push_str(": ");
        }
        ret.push_str(lenient_str(&self.detail).unwrap_or("error"));
        if let Some(code) = lenient_str(&self.code) {
            ret.push_str(&format!(" [{}]", code));
        }
        let nested = describe_field_errors(&self.errors);
        if let Some(nested) = nested {
            ret.push_str(&format!(" ({})", nested));
        }
        ret
    }
}

fn describe_field_errors(errors: &Option<Lenient<Vec<Lenient<FieldError>>>>) -> Option<String> {
    let errors = lenient_list(errors);
    if errors.is_empty() {
        None
    } else {
        Some(join_limited(
            errors.iter().map(|x| x.describe()).collect(),
            "; ",
        ))
    }
}

impl ErrorResponse {
    fn code(&self) -> Option<&str> {
        lenient_str(&self.code)
    }

    /// A human readable message built from everything useful in the body, if anything
    fn message(&self) -> Option<String> {
        let detail = match &self.detail {
            Some(Detail::Text(text)) => Some(text.clone()),
            Some(Detail::Validation(list)) => {
                let list: Vec<String> = list
                    .iter()
                    .filter_map(Lenient::get)
                    .map(ValidationError::describe)
                    .collect();
                if list.is_empty() {
                    Some("Request validation failed".to_string())
                } else {
                    Some(format!(
                        "Request validation failed: {}",
                        join_limited(list, "; ")
                    ))
                }
            }
            Some(Detail::Other(_)) | None => None,
        };

        match (detail, describe_field_errors(&self.errors)) {
            (Some(detail), Some(errors)) => Some(format!(
                "{}. Errors: {}",
                detail.trim_end_matches('.'),
                errors
            )),
            (Some(detail), None) => Some(detail),
            (None, Some(errors)) => Some(format!("Errors: {}", errors)),
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    fn err_for(status: u16, body: Vec<u8>) -> Error {
        Response::new(body, status).error_for_status().unwrap_err()
    }

    #[derive(Serialize)]
    struct FastApiError<'a> {
        loc: Vec<LocItem<'a>>,
        msg: &'a str,
        #[serde(rename = "type")]
        kind: &'a str,
    }

    #[derive(Serialize)]
    #[serde(untagged)]
    enum LocItem<'a> {
        Str(&'a str),
        Int(u32),
    }

    #[derive(Serialize)]
    struct FastApiBody<'a> {
        detail: Vec<FastApiError<'a>>,
    }

    #[derive(Serialize)]
    struct EtebaseField<'a> {
        field: &'a str,
        code: &'a str,
        detail: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        errors: Option<Vec<EtebaseField<'a>>>,
    }

    #[derive(Serialize)]
    struct EtebaseBody<'a> {
        code: &'a str,
        detail: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        errors: Option<Vec<EtebaseField<'a>>>,
    }

    #[test]
    fn success_is_ok() {
        assert!(Response::new(vec![], 200).error_for_status().is_ok());
        assert!(Response::new(vec![], 204).error_for_status().is_ok());
    }

    #[test]
    fn fastapi_validation_422() {
        let body = rmp_serde::to_vec_named(&FastApiBody {
            detail: vec![
                FastApiError {
                    loc: vec![
                        LocItem::Str("body"),
                        LocItem::Str("deps"),
                        LocItem::Int(0),
                        LocItem::Str("etag"),
                    ],
                    msg: "field required",
                    kind: "value_error.missing",
                },
                FastApiError {
                    loc: vec![LocItem::Str("query"), LocItem::Str("limit")],
                    msg: "value is not a valid integer",
                    kind: "type_error.integer",
                },
            ],
        })
        .unwrap();

        assert_eq!(
            err_for(422, body),
            Error::Http(
                "HTTP error 422! Request validation failed: body.deps.0.etag: field required; \
                 query.limit: value is not a valid integer"
                    .to_string()
            )
        );
    }

    #[test]
    fn conflict_409_with_nested_errors() {
        let body = rmp_serde::to_vec_named(&EtebaseBody {
            code: "field_errors",
            detail: "Items failed to validate.",
            errors: Some(vec![
                EtebaseField {
                    field: "item-uid-1",
                    code: "dep_failed",
                    detail: "Dependencies failed to validate",
                    errors: Some(vec![EtebaseField {
                        field: "etag",
                        code: "wrong_etag",
                        detail: "Wrong etag",
                        errors: None,
                    }]),
                },
                EtebaseField {
                    field: "item-uid-2",
                    code: "stale_stoken",
                    detail: "Stale stoken.",
                    errors: None,
                },
            ]),
        })
        .unwrap();

        assert_eq!(
            err_for(409, body),
            Error::Conflict(
                "Items failed to validate. Errors: item-uid-1: Dependencies failed to validate \
                 [dep_failed] (etag: Wrong etag [wrong_etag]); item-uid-2: Stale stoken. \
                 [stale_stoken]"
                    .to_string()
            )
        );
    }

    #[test]
    fn plain_code_and_detail() {
        let body = |code, detail| {
            rmp_serde::to_vec_named(&EtebaseBody {
                code,
                detail,
                errors: None,
            })
            .unwrap()
        };

        assert_eq!(
            err_for(401, body("token_expired", "Token expired")),
            Error::Unauthorized("Token expired".to_string())
        );
        assert_eq!(
            err_for(404, body("not_found", "Collection not found")),
            Error::NotFound("Collection not found".to_string())
        );
        assert_eq!(
            err_for(400, body("bad_request", "Something is off")),
            Error::Http("HTTP error 400! Code: 'bad_request'. Something is off".to_string())
        );
    }

    #[test]
    fn unexpected_fields_do_not_lose_everything() {
        #[derive(Serialize)]
        struct Weird<'a> {
            code: u32,
            detail: &'a str,
            errors: &'a str,
            extra: Vec<u32>,
        }

        let body = rmp_serde::to_vec_named(&Weird {
            code: 5,
            detail: "Still useful",
            errors: "not a list",
            extra: vec![1, 2],
        })
        .unwrap();
        assert_eq!(
            err_for(403, body),
            Error::PermissionDenied("Still useful".to_string())
        );

        // Only a code: use it rather than the generic default
        #[derive(Serialize)]
        struct CodeOnly<'a> {
            code: &'a str,
        }
        let body = rmp_serde::to_vec_named(&CodeOnly { code: "some_code" }).unwrap();
        assert_eq!(err_for(409, body), Error::Conflict("some_code".to_string()));
    }

    #[test]
    fn many_errors_are_truncated() {
        let fields: Vec<String> = (0..15).map(|i| format!("f{}", i)).collect();
        let body = rmp_serde::to_vec_named(&EtebaseBody {
            code: "field_errors",
            detail: "Failed",
            errors: Some(
                fields
                    .iter()
                    .map(|f| EtebaseField {
                        field: f,
                        code: "c",
                        detail: "d",
                        errors: None,
                    })
                    .collect(),
            ),
        })
        .unwrap();

        let msg = err_for(409, body).to_string();
        assert!(msg.contains("f9: d [c]"), "{}", msg);
        assert!(!msg.contains("f10"), "{}", msg);
        assert!(msg.ends_with("; ... and 5 more"), "{}", msg);
    }

    #[test]
    fn undecodable_body() {
        assert_eq!(
            err_for(502, b"<html>Bad Gateway</html>".to_vec()),
            Error::TemporaryServerError(
                "Failed to decode error response (HTTP 502): \"<html>Bad Gateway</html>\""
                    .to_string()
            )
        );
        assert_eq!(
            err_for(418, b"I'm a teapot\xff".to_vec()),
            Error::Http(
                "HTTP error 418! Failed to decode error response (HTTP 418): \"I'm a teapot\u{fffd}\""
                    .to_string()
            )
        );

        let long = vec![b'a'; 1000];
        let msg = err_for(500, long).to_string();
        assert!(msg.ends_with(&format!("\"{}\"...", "a".repeat(BODY_SNIPPET_LEN))));

        // Empty bodies fall back to the defaults
        assert_eq!(
            err_for(500, vec![]),
            Error::ServerError("Server error".to_string())
        );
        assert_eq!(
            err_for(422, vec![]),
            Error::Http("HTTP error 422! No details provided.".to_string())
        );
    }
}
