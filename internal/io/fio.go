// Copyright © 2026, Vitalii Tarasenko. All rights reserved.

package io

import (
	"os"
	"strings"
)

type InputFile struct {
	path   string
	handle *os.File
	info   os.FileInfo
}

type OutputFile struct {
	path   string
	handle *os.File
}

func OpenInputFile(filePath string) (in InputFile, err error) {
	in.path = filePath

	if in.handle, err = os.Open(filePath); err != nil {
		return InputFile{path: filePath, handle: nil}, err
	}

	if in.info, err = in.handle.Stat(); err != nil {
		in.Close()
		return InputFile{path: filePath, handle: nil}, err
	}

	return in, nil
}

func (in *InputFile) Close() {
	if err := in.handle.Close(); err != nil {
		panic(err)
	}
}

func (in *InputFile) GetSize() int64 {
	return in.info.Size()
}

func (in *InputFile) LoadSalt(salt []byte) (err error) {
	if _, err = in.handle.Read(salt); err != nil {
		return err
	}

	return nil
}

func (in *InputFile) Read(block []byte) (err error) {
	if _, err = in.handle.Read(block); err != nil {
		return err
	}

	return nil
}

func CreateOutputFile(filePath string) (out OutputFile, err error) {
	out.path = strings.Join([]string{filePath, "tmp"}, ".")

	if out.handle, err = os.Create(out.path); err != nil {
		return OutputFile{path: filePath, handle: nil}, err
	}

	return out, nil
}

func (out *OutputFile) Close() {
	if err := out.handle.Close(); err != nil {
		panic(err)
	}
	
	if err := os.Rename(out.path, strings.TrimSuffix(out.path, ".tmp")); err != nil {
		panic(err)
	}
}

func (out *OutputFile) Cleanup() {
	if err := os.Remove(out.path); err != nil {
		panic(err)
	}
}

func (out *OutputFile) StoreSalt(salt []byte) (err error) {
	if _, err = out.handle.Write(salt); err != nil {
		return err
	}

	return nil
}

func (out *OutputFile) Sync() (err error) {
	if err = out.handle.Sync(); err != nil {
		return err
	}

	return nil
}

func (out *OutputFile) Write(block []byte) (err error) {
	if _, err = out.handle.Write(block); err != nil {
		return err
	}

	return nil
}
