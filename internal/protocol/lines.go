package protocol

import (
	"bufio"
	"errors"
	"io"
)

// ErrLineTooLong is a line longer than MaxLine bytes before its "\n".
var ErrLineTooLong = &FrameError{Msg: "a line longer than 65536 bytes"}

// ErrTruncated is input that ended inside a line.
var ErrTruncated = &FrameError{Msg: "input ended inside a line"}

// LineReader splits input into lines of at most MaxLine bytes.
type LineReader struct{ r *bufio.Reader }

// NewLineReader reads lines from r.
func NewLineReader(r io.Reader) *LineReader {
	return &LineReader{r: bufio.NewReaderSize(r, MaxLine+1)}
}

// Next returns the next line without its "\n". The slice is valid until the
// next call. It returns io.EOF at a clean end of input, ErrTruncated when the
// input ends inside a line, ErrLineTooLong for a line over MaxLine, or the
// reader's own error.
func (l *LineReader) Next() ([]byte, error) {
	line, err := l.r.ReadSlice('\n')
	switch {
	case err == nil:
		return line[:len(line)-1], nil
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, ErrLineTooLong
	case errors.Is(err, io.EOF):
		if len(line) == 0 {
			return nil, io.EOF
		}
		return nil, ErrTruncated
	}
	return nil, err
}
