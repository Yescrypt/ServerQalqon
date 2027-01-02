package inventory

import (
	"errors"
	"io"
	"os"
	"slices"
	"syscall"
	"time"
)

const maxFileSize = 50 << 20

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file is too large")
	errTooMany    = errors.New("too many entries in a folder")
)

// readFile returns the content and the change time of a file inside dir.
//
// os.Root refuses links that lead out of dir, such as package-lock.json ->
// /etc/shadow. A FIFO would block us for ever and opening a device can already
// act on it, so the type is checked before opening. The check is repeated on
// the open file, because the file could be swapped in between; O_NONBLOCK keeps
// that short moment harmless.
func readFile(dir *os.Root, name string) ([]byte, time.Time, error) {
	return readFileUpTo(dir, name, maxFileSize)
}

func readFileUpTo(dir *os.Root, name string, limit int64) ([]byte, time.Time, error) {
	file, info, err := openRegular(dir, name)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer file.Close()
	if info.Size() > limit {
		return nil, time.Time{}, errTooLarge
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if int64(len(content)) > limit { // it grew while we were reading
		return nil, time.Time{}, errTooLarge
	}
	return content, info.ModTime(), nil
}

// openRegular opens a file inside dir with all the checks that readFile describes.
func openRegular(dir *os.Root, name string) (*os.File, os.FileInfo, error) {
	if info, err := dir.Stat(name); err != nil {
		return nil, nil, err
	} else if !info.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	file, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// readHead returns at most the first size bytes of a file, however long it is.
func readHead(dir *os.Root, name string, size int64) ([]byte, error) {
	file, _, err := openRegular(dir, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, size))
}

// listFolder returns the sorted names in a folder inside dir. When there are
// more than limit, it returns some of them together with errTooMany.
func listFolder(dir *os.Root, name string, limit int) ([]string, error) {
	folder, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer folder.Close()
	names, err := folder.Readdirnames(limit + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > limit {
		return names[:limit], errTooMany
	}
	slices.Sort(names)
	return names, nil
}

// exists tells whether dir has something with this name, of any type.
func exists(dir *os.Root, name string) bool {
	_, err := dir.Lstat(name)
	return err == nil
}
