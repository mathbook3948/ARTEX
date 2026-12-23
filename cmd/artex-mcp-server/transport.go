package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	parseErrorLine   = `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`
	duplicateIDError = `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"the id of an unanswered request was used again"}}`
)

// lineTransport carries one JSON-RPC message per line. Unlike the SDK's stdio
// transport it answers a line that is not a message with a parse error and
// carries on, and at the end of the input it stops only once every request has
// its response, so `printf ... | artex-mcp-server` gets answers.
type lineTransport struct {
	in  io.Reader
	out io.Writer
}

func (t *lineTransport) Connect(context.Context) (mcp.Connection, error) {
	c := &lineConn{out: t.out, lines: make(chan []byte), closed: make(chan struct{}),
		idle: sync.NewCond(&sync.Mutex{}), pending: map[jsonrpc.ID]struct{}{}}
	go c.scan(t.in)
	return c, nil
}

type lineConn struct {
	writeMu sync.Mutex
	out     io.Writer

	lines   chan []byte
	scanErr error // set before lines is closed

	closeOnce sync.Once
	closed    chan struct{}

	idle    *sync.Cond
	pending map[jsonrpc.ID]struct{} // requests without a response
	unsent  int                     // requests whose response has not been written
	ended   bool
}

func (c *lineConn) scan(in io.Reader) {
	defer close(c.lines)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCRequest)
	for scanner.Scan() {
		select {
		case c.lines <- bytes.Clone(bytes.TrimSpace(scanner.Bytes())):
		case <-c.closed:
			return
		}
	}
	c.scanErr = scanner.Err()
}

func (c *lineConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		var line []byte
		var ok bool
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.closed:
			return nil, io.EOF
		case line, ok = <-c.lines:
		}
		if !ok {
			c.awaitResponses()
			if c.scanErr != nil {
				return nil, c.scanErr
			}
			return nil, io.EOF
		}
		if len(line) == 0 {
			continue
		}
		msg, err := jsonrpc.DecodeMessage(line)
		if err != nil {
			if err := c.writeLine([]byte(parseErrorLine)); err != nil {
				return nil, err
			}
			continue
		}
		if req, isRequest := msg.(*jsonrpc.Request); isRequest && req.IsCall() && !c.track(req.ID) {
			if err := c.writeLine([]byte(duplicateIDError)); err != nil {
				return nil, err
			}
			continue
		}
		return msg, nil
	}
}

// track records a request; false means id already belongs to an unanswered one.
func (c *lineConn) track(id jsonrpc.ID) bool {
	c.idle.L.Lock()
	defer c.idle.L.Unlock()
	if _, used := c.pending[id]; used {
		return false
	}
	c.pending[id] = struct{}{}
	c.unsent++
	return true
}

func (c *lineConn) awaitResponses() {
	c.idle.L.Lock()
	defer c.idle.L.Unlock()
	for c.unsent > 0 && !c.ended {
		c.idle.Wait()
	}
}

func (c *lineConn) Write(_ context.Context, msg jsonrpc.Message) error {
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return err
	}
	resp, isResponse := msg.(*jsonrpc.Response)
	if !isResponse {
		return c.writeLine(data)
	}
	// The client may use the id again as soon as it reads the line.
	c.idle.L.Lock()
	delete(c.pending, resp.ID)
	c.idle.L.Unlock()
	err = c.writeLine(data)
	c.idle.L.Lock()
	c.unsent--
	c.idle.L.Unlock()
	c.idle.Broadcast()
	return err
}

func (c *lineConn) writeLine(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.out.Write(append(data, '\n'))
	return err
}

func (c *lineConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.idle.L.Lock()
		c.ended = true
		c.idle.L.Unlock()
		c.idle.Broadcast()
	})
	return nil
}

func (c *lineConn) SessionID() string { return "" }
