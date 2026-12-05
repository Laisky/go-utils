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

// GZCompressor compress by gz with buf
type Gzip struct {
	*option
	buf      *bufio.Writer
	gzWriter *gzip.Writer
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

// NewGZip create new GZCompressor
func NewGZip(writer io.Writer, opts ...Option) (*Gzip, error) {
	opt := &option{
		level:       defaultGzipLevel,
		bufSizeByte: defaultBufSizeByte,
	}
	var err error
	for _, of := range opts {
		if err = of(opt); err != nil {
			return nil, errors.Wrap(err, "set option")
		}
	}
	c := &Gzip{option: opt, buf: bufio.NewWriterSize(writer, opt.bufSizeByte)}
	if c.gzWriter, err = gzip.NewWriterLevel(c.buf, c.level); err != nil {
		return nil, errors.Wrap(err, "create gzip writer")
	}

	return c, nil
}

// Write write bytes via compressor
func (c *Gzip) Write(d []byte) (int, error) {
	n, err := c.gzWriter.Write(d)
	if err != nil {
		return n, errors.Wrap(err, "write compressed data")
	}
	return n, nil
}

// WriteString write string via compressor
func (c *Gzip) WriteString(d string) (int, error) {
	return c.Write([]byte(d))
}

// Flush flush buffer bytes into bottom writer with gz meta footer
func (c *Gzip) Flush() (err error) {
	if err = c.gzWriter.Close(); err != nil {
		return errors.Wrap(err, "close gzip writer")
	}
	if err = c.buf.Flush(); err != nil {
		return errors.Wrap(err, "flush buffer")
	}
	c.gzWriter.Reset(c.buf)
	return nil
}

// WriteFooter write gz footer
func (c *Gzip) WriteFooter() (err error) {
	if err = c.gzWriter.Close(); err != nil {
		return errors.Wrap(err, "close gzip writer for footer")
	}
	c.gzWriter.Reset(c.buf)
	return nil
}

// PGZip parallel gzip compressor
//
// call `NewPGZip` to create new PGZip
type PGZip struct {
	*option
	buf      *bufio.Writer
	gzWriter *pgzip.Writer
}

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

// NewPGZip create new PGZCompressor
func NewPGZip(writer io.Writer, opts ...Option) (*PGZip, error) {
	opt := &option{
		level:         defaultPGzipLevel,
		bufSizeByte:   defaultBufSizeByte,
		nBlock:        defaultPgzipNBlock,
		blockSizeByte: defaultPgzipBlockSize,
	}
	var err error
	for _, of := range opts {
		if err = of(opt); err != nil {
			return nil, errors.Wrap(err, "set option")
		}
	}
	c := &PGZip{option: opt, buf: bufio.NewWriterSize(writer, opt.bufSizeByte)}
	if c.gzWriter, err = pgzip.NewWriterLevel(c.buf, c.level); err != nil {
		return nil, errors.Wrap(err, "new pgzip")
	}
	if err = c.gzWriter.SetConcurrency(opt.blockSizeByte, opt.nBlock); err != nil {
		return nil, errors.Wrap(err, "set pgzip concurency")
	}

	return c, nil
}

// Write write bytes via compressor
func (c *PGZip) Write(d []byte) (int, error) {
	n, err := c.gzWriter.Write(d)
	if err != nil {
		return n, errors.Wrap(err, "write compressed data")
	}
	return n, nil
}

// WriteString write string via compressor
func (c *PGZip) WriteString(d string) (int, error) {
	return c.Write([]byte(d))
}

// Flush flush buffer bytes into bottom writer with gz meta footer
func (c *PGZip) Flush() (err error) {
	if err = c.gzWriter.Close(); err != nil {
		return errors.Wrap(err, "close pgzip writer")
	}
	if err = c.buf.Flush(); err != nil {
		return errors.Wrap(err, "flush pgzip buffer")
	}
	c.gzWriter.Reset(c.buf)
	return nil
}

// WriteFooter write gz footer
func (c *PGZip) WriteFooter() (err error) {
	if err = c.gzWriter.Close(); err != nil {
		return errors.Wrap(err, "close pgzip writer for footer")
	}
	c.gzWriter.Reset(c.buf)
	return nil
}
