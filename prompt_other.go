// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

//go:build !darwin

package main

import (
	"errors"
)

func getPIN(serial uint32, retries int) (string, error) {
	return "", errors.New("not supported")
}
