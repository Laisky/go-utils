// Package compress contains some useful tools to compress/decompress data or files
package compress

import (
	"bufio"
	"compress/gzip"
	"io"
	"sync"

	"github.com/Laisky/errors/v2"
	"github.com/klauspost/pgzip"
)

const (
	defaultGzipLevel      = gzip.DefaultCompression
	defaultPGzipLevel     = pgzip.DefaultCompression
	defaultBufSizeByte    = 4 * 1024 * 1024
	defaultPgzipNBlock    = 16
	defaultPgzipBlockSize = 250000
)

// gzipWriters reuses standard gzip state, not caller-owned buffers or writers.
var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// GzCompress writes one standard gzip member without closing or flushing out.
// If it returns an error, out may contain partial or invalid compressed data;
// discard that output. For atomic publication, stage the output in the caller
// and publish it only after compression succeeds.
func GzCompress(in io.Reader, out io.Writer) error {
	gz := gzipWriters.Get().(*gzip.Writer) //nolint:forcetypeassert // the pool contains gzip writers
	gz.Reset(out)
	if _, err := io.Copy(gz, in); err != nil {
		return errors.Wrap(err, "copy data")
	}
	if err := gz.Close(); err != nil {
		return errors.Wrap(err, "close gzip")
	}
	gz.Reset(io.Discard)
	gzipWriters.Put(gz)
	return nil
}

// gzDecompressOption holds the settings used by GzDecompress, currently the maximum number of decompressed bytes it
// may write.
type gzDecompressOption struct {
	maxBytes int64
}

// apply resets o to its defaults (a 1GB decompression limit) and then applies each option in fs in order. It returns o
// configured with the options, or an error wrapping the first option that fails validation.
func (o *gzDecompressOption) apply(fs ...GzDecompressOption) (*gzDecompressOption, error) {
	// set default
	o.maxBytes = 1 * 1024 * 1024 * 1024 // 1GB

	// apply opts
	for _, f := range fs {
		if err := f(o); err != nil {
			return nil, errors.Wrap(err, "apply gz decompress option")
		}
	}

	return o, nil
}

// GzDecompressOption optional arguments for GzDecompress
type GzDecompressOption func(*gzDecompressOption) error

// WithGzDecompressMaxBytes sets the positive maximum number of output bytes.
// The default is 1 GiB.
func WithGzDecompressMaxBytes(bytes int64) GzDecompressOption {
	return func(o *gzDecompressOption) error {
		if bytes <= 0 {
			return errors.Errorf("max bytes must be greater than 0")
		}

		o.maxBytes = bytes
		return nil
	}
}

// GzDecompress reads gzip members and writes at most the configured byte limit.
// The reader and writer remain open. As with io.Copy, errors can leave a partial output.
func GzDecompress(in io.Reader, out io.Writer, opts ...GzDecompressOption) error {
	opt, err := new(gzDecompressOption).apply(opts...)
	if err != nil {
		return errors.Wrap(err, "apply opts")
	}

	gz, err := gzip.NewReader(in)
	if err != nil {
		return errors.Wrap(err, "new gzip reader")
	}

	if _, err := io.Copy(out, io.LimitReader(gz, opt.maxBytes)); err != nil {
		return errors.Wrap(err, "copy decompressed gzip")
	}
	// Read through the end of the stream to distinguish exact limits from
	// partial streams, checksum errors, and one byte beyond the limit.
	var extra [1]byte
	if _, err := io.ReadFull(gz, extra[:]); err != io.EOF {
		if err != nil {
			return errors.Wrap(err, "finish reading gzip")
		}
		return errors.Errorf("decompressed bytes exceed limit %d", opt.maxBytes)
	}

	return nil
}

// Compressor interface of compressor
type Compressor interface {
	Write([]byte) (int, error)
	WriteString(string) (int, error)
	// write footer and flust to lower writer
	Flush() error
	// write footer without flush
	WriteFooter() error
}

type option struct {
	level, bufSizeByte,
	nBlock, blockSizeByte int
}

// CompressOptFunc options for compressor
type Option func(*option) error

// apply runs the streaming options in the order supplied by the caller.
func (o *option) apply(opts []Option) error {
	for _, set := range opts {
		if err := set(o); err != nil {
			return errors.Wrap(err, "set option")
		}
	}
	return nil
}

// Gzip is a buffered streaming compressor using the standard gzip writer.
type Gzip struct{ gzipStream }

// gzipCodec is the member writer contract shared by the serial and parallel backends.
type gzipCodec interface {
	io.WriteCloser
	Reset(io.Writer)
}

// gzipStream owns buffering and the gzip member lifecycle for both streaming writers.
type gzipStream struct {
	buf   *bufio.Writer
	codec gzipCodec
	name  string
}

// Write writes bytes into the current gzip member.
func (s *gzipStream) Write(data []byte) (int, error) {
	n, err := s.codec.Write(data)
	return n, errors.Wrap(err, "write compressed data")
}

// WriteString writes a string into the current gzip member.
func (s *gzipStream) WriteString(data string) (int, error) { return s.Write([]byte(data)) }

// Flush completes the member, flushes the buffered destination, and starts a fresh member.
func (s *gzipStream) Flush() error {
	if err := s.codec.Close(); err != nil {
		return errors.Wrap(err, "close "+s.name+" writer")
	}
	if err := s.buf.Flush(); err != nil {
		msg := "flush buffer"
		if s.name == "pgzip" {
			msg = "flush pgzip buffer"
		}
		return errors.Wrap(err, msg)
	}
	s.codec.Reset(s.buf)
	return nil
}

// WriteFooter completes the current member without flushing the buffered destination.
func (s *gzipStream) WriteFooter() error {
	if err := s.codec.Close(); err != nil {
		return errors.Wrap(err, "close "+s.name+" writer for footer")
	}
	s.codec.Reset(s.buf)
	return nil
}

// WithBufSizeByte set compressor buf size
func WithBufSizeByte(n int) Option {
	return func(opt *option) error {
		if n < 0 {
			return errors.Errorf("`BufSizeByte` should great than or equal to 0")
		}

		opt.bufSizeByte = n
		return nil
	}
}

// WithLevel set compressor compress level
func WithLevel(n int) Option {
	return func(opt *option) error {
		opt.level = n
		return nil
	}
}

// NewGZip creates a buffered, standard streaming gzip compressor.
func NewGZip(writer io.Writer, opts ...Option) (*Gzip, error) {
	opt := option{level: defaultGzipLevel, bufSizeByte: defaultBufSizeByte}
	if err := opt.apply(opts); err != nil {
		return nil, errors.Wrap(err, "configure gzip stream")
	}
	buf := bufio.NewWriterSize(writer, opt.bufSizeByte)
	codec, err := gzip.NewWriterLevel(buf, opt.level)
	if err != nil {
		return nil, errors.Wrap(err, "create gzip writer")
	}
	return &Gzip{gzipStream{buf: buf, codec: codec, name: "gzip"}}, nil
}

// PGZip is a buffered streaming compressor using parallel gzip blocks.
type PGZip struct{ gzipStream }

// WithPGzipNBlocks set compressor blocks
func WithPGzipNBlocks(nBlock int) Option {
	return func(opt *option) error {
		if nBlock < 0 {
			return errors.Errorf("nBlock size must greater than 0, got %d", nBlock)
		}

		opt.nBlock = nBlock
		return nil
	}
}

// WithPGzipBlockSize set compressor blocks
func WithPGzipBlockSize(bytes int) Option {
	return func(opt *option) error {
		if bytes <= 0 {
			return errors.Errorf("block size must greater than 0, got %d", bytes)
		}

		opt.blockSizeByte = bytes
		return nil
	}
}

// NewPGZip creates a buffered, parallel streaming gzip compressor.
func NewPGZip(writer io.Writer, opts ...Option) (*PGZip, error) {
	opt := option{
		level:         defaultPGzipLevel,
		bufSizeByte:   defaultBufSizeByte,
		nBlock:        defaultPgzipNBlock,
		blockSizeByte: defaultPgzipBlockSize,
	}
	if err := opt.apply(opts); err != nil {
		return nil, errors.Wrap(err, "configure parallel gzip stream")
	}
	buf := bufio.NewWriterSize(writer, opt.bufSizeByte)
	codec, err := pgzip.NewWriterLevel(buf, opt.level)
	if err != nil {
		return nil, errors.Wrap(err, "new pgzip")
	}
	if err := codec.SetConcurrency(opt.blockSizeByte, opt.nBlock); err != nil {
		return nil, errors.Wrap(err, "set pgzip concurency")
	}
	return &PGZip{gzipStream{buf: buf, codec: codec, name: "pgzip"}}, nil
}
