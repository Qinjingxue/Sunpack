use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FieldLocation {
    Head,
    Body,
    Tail,
}

impl FieldLocation {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Head => "head",
            Self::Body => "body",
            Self::Tail => "tail",
        }
    }

    pub(crate) fn possible_missing_volume(self) -> bool {
        self == Self::Tail
    }
}

#[derive(Clone, Copy, Debug)]
enum ReadCause {
    Short,
    InvalidField,
    Io(io::ErrorKind),
}

#[derive(Clone, Debug)]
pub(crate) struct ReadFault {
    cause: ReadCause,
    pub(crate) operation: &'static str,
    pub(crate) field: &'static str,
    pub(crate) location: FieldLocation,
    pub(crate) offset: u64,
    pub(crate) requested: usize,
    pub(crate) actual: usize,
    pub(crate) source_len: u64,
    pub(crate) volume_number: Option<u32>,
    pub(crate) missing_volume_hint: bool,
    pub(crate) os_error: Option<i32>,
    pub(crate) detail: Cow<'static, str>,
}

impl ReadFault {
    pub(crate) fn physical(
        operation: &'static str,
        offset: u64,
        requested: usize,
        actual: usize,
        source_len: u64,
        error: &io::Error,
    ) -> Self {
        Self {
            cause: match error.kind() {
                io::ErrorKind::UnexpectedEof => ReadCause::Short,
                kind => ReadCause::Io(kind),
            },
            os_error: error.raw_os_error(),
            detail: error.to_string().into(),
            ..Self::short_read(operation, offset, requested, actual, source_len)
        }
    }

    pub(crate) fn short_read(
        operation: &'static str,
        offset: u64,
        requested: usize,
        actual: usize,
        source_len: u64,
    ) -> Self {
        Self {
            cause: ReadCause::Short,
            operation,
            field: "",
            location: FieldLocation::Body,
            offset,
            requested,
            actual,
            source_len,
            volume_number: None,
            missing_volume_hint: false,
            os_error: None,
            detail: "requested bytes extend beyond available input".into(),
        }
    }

    pub(crate) fn invalid_field(
        operation: &'static str,
        offset: u64,
        field_size: usize,
        source_len: u64,
        detail: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            cause: ReadCause::InvalidField,
            detail: detail.into(),
            ..Self::short_read(operation, offset, field_size, field_size, source_len)
        }
    }

    pub(crate) fn with_field(mut self, field: &'static str, location: FieldLocation) -> Self {
        self.field = field;
        self.location = location;
        self
    }

    pub(crate) fn with_volume(mut self, volume_number: u32) -> Self {
        self.volume_number = Some(volume_number);
        self
    }

    pub(crate) fn with_possible_missing_volume(mut self) -> Self {
        self.missing_volume_hint = true;
        self
    }

    pub(crate) fn possible_missing_volume(&self) -> bool {
        self.missing_volume_hint || self.location.possible_missing_volume()
    }

    pub(crate) fn from_io(
        error: io::Error,
        operation: &'static str,
        offset: u64,
        requested: usize,
        actual: usize,
        source_len: u64,
    ) -> Self {
        match error.downcast::<Self>() {
            Ok(existing) => existing,
            Err(error) => Self::physical(operation, offset, requested, actual, source_len, &error),
        }
    }

    pub(crate) fn is_io_error(&self) -> bool {
        matches!(self.cause, ReadCause::Io(_))
    }

    pub(crate) fn code(&self) -> &'static str {
        match self.cause {
            ReadCause::Short => "unexpected_eof",
            ReadCause::InvalidField => "invalid_field",
            ReadCause::Io(_) => "io_error",
        }
    }

    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self.cause {
            ReadCause::Short => io::ErrorKind::UnexpectedEof,
            ReadCause::InvalidField => io::ErrorKind::InvalidData,
            ReadCause::Io(kind) => kind,
        }
    }

    pub(crate) fn into_io_error(self) -> io::Error {
        io::Error::new(self.io_kind(), self)
    }
}

impl fmt::Display for ReadFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} field={} location={} offset={} requested={} actual={} source_len={}: {}",
            self.code(),
            self.field,
            self.location.as_str(),
            self.offset,
            self.requested,
            self.actual,
            self.source_len,
            self.detail
        )
    }
}

impl Error for ReadFault {}

pub(crate) fn read_exact_field<R: Read + Seek>(
    reader: &mut R,
    buffer: &mut [u8],
    source_len: u64,
    field: &'static str,
    location: FieldLocation,
) -> Result<(), ReadFault> {
    let offset = reader.stream_position().map_err(|error| {
        ReadFault::from_io(error, "tell", 0, 0, 0, source_len).with_field(field, location)
    })?;
    let mut actual = 0usize;
    while actual < buffer.len() {
        match reader.read(&mut buffer[actual..]) {
            Ok(0) => {
                return Err(ReadFault::short_read(
                    "read_exact",
                    offset,
                    buffer.len(),
                    actual,
                    source_len,
                )
                .with_field(field, location));
            }
            Ok(count) => actual += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(ReadFault::from_io(
                    error,
                    "read_exact",
                    offset,
                    buffer.len(),
                    actual,
                    source_len,
                )
                .with_field(field, location));
            }
        }
    }
    Ok(())
}

pub(crate) fn seek_field<R: Seek>(
    reader: &mut R,
    offset: u64,
    source_len: u64,
    field: &'static str,
    location: FieldLocation,
) -> Result<u64, ReadFault> {
    reader.seek(SeekFrom::Start(offset)).map_err(|error| {
        ReadFault::from_io(error, "seek", offset, 0, 0, source_len).with_field(field, location)
    })
}
