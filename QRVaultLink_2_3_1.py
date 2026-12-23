#!/usr/bin/env python3
"""QRVaultLink graphical application.

Encrypted QR codes for moving passwords, short texts and small files (key files
too, as ordinary files) on paper or on screen - and messages hidden inside PNG
pictures. Encryption is by password only, in the FSS3 format of File Secure
Suite 3 (Argon2id + AES-256-GCM), so encrypted content can also be opened with
File Secure Suite 3 and FSS3 Mobile. QR codes of QRVaultLink 1.0 (FSS1) made
with a password are still read.

Requires PySide6, cryptography (44 or later, for Argon2id) and numpy. Reading QR codes from pictures also
needs zxing-cpp (recommended) and/or opencv-python; the webcam needs opencv-python.
Generated and received data is stored beside the application.
"""

from __future__ import annotations

APP_VERSION = "2.3.1"

import os
import sys
import re
import stat
import json
import gzip
import zlib
import struct
import secrets
import hashlib
import datetime
import platform
import base64
import shutil
import tempfile
import collections, itertools
from pathlib import Path
from collections.abc import Sequence
from typing import Optional, Union

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    sys.exit(('cryptography 44 or later is needed.\n'
              'Install it with:  pip install --upgrade cryptography\n'
              'Install all the libraries with:  pip install -r requirements.txt'))

try:
    import numpy as np
except ImportError:
    sys.exit(('numpy is not installed.\n'
              'Install it with:  pip install numpy\n'
              'Install all the libraries with:  pip install -r requirements.txt'))

try:
    import zxingcpp                     # best reader for dense or difficult QR codes
except ImportError:
    zxingcpp = None

try:
    import cv2                          # webcam, and a second QR reader
    try:
        cv2.utils.logging.setLogLevel(cv2.utils.logging.LOG_LEVEL_SILENT)
    except Exception:
        pass
except ImportError:
    cv2 = None

try:
    from PySide6.QtCore import Qt, QObject, QThread, Signal, QTimer, QUrl, QBuffer, QIODevice
    from PySide6.QtGui import QFont, QGuiApplication, QDesktopServices, QImage, QPixmap
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QLabel, QPushButton, QLineEdit,
        QPlainTextEdit, QVBoxLayout, QHBoxLayout, QFrame, QStackedWidget,
        QScrollArea, QSplitter, QButtonGroup, QFileDialog, QProgressBar, QToolButton,
        QCheckBox, QComboBox, QDialog, QSizePolicy, QMessageBox,
    )
except ImportError:
    sys.exit(
        ('PySide6 is not installed.\n'
         'Install it with:  pip install PySide6\n'
         'Install all the libraries with:  pip install -r requirements.txt\n'
         f"Then start the program again:  python {os.path.basename(__file__)}")
    )

# 
# QR Code generator library (Python)
# 
# Copyright (c) Project Nayuki. (MIT License)
# https://www.nayuki.io/page/qr-code-generator-library
# 
# Permission is hereby granted, free of charge, to any person obtaining a copy of
# this software and associated documentation files (the "Software"), to deal in
# the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
# the Software, and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
# - The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
# - The Software is provided "as is", without warranty of any kind, express or
#   implied, including but not limited to the warranties of merchantability,
#   fitness for a particular purpose and noninfringement. In no event shall the
#   authors or copyright holders be liable for any claim, damages or other
#   liability, whether in an action of contract, tort or otherwise, arising from,
#   out of or in connection with the Software or the use or other dealings in the
#   Software.
# 


# ---- QR Code symbol class ----

class QrCode:
	"""A QR Code symbol (ISO/IEC 18004 Model 2), covering versions 1-40, all 4 error
	correction levels, and the numeric/alphanumeric/byte encoding modes. QRVaultLink calls
	QrCode.encode_segments() with QrSegment.make_segments(); the constructor below is the
	encoding/drawing machinery that call needs."""
	
	# ---- Static factory function ----
	
	@staticmethod
	def encode_text(text: str, ecl: QrCode.Ecc) -> QrCode:
		"""Returns a QR Code representing the given Unicode text string at the given
		error correction level. The smallest possible QR Code version is automatically
		chosen for the output. The ECC level of the result may be higher than the ecl
		argument if it can be done without increasing the version."""
		segs: list[QrSegment] = QrSegment.make_segments(text)
		return QrCode.encode_segments(segs, ecl)
	
	
	@staticmethod
	def encode_segments(segs: Sequence[QrSegment], ecl: QrCode.Ecc, minversion: int = 1, maxversion: int = 40, mask: int = -1, boostecl: bool = True) -> QrCode:
		"""Returns a QR Code representing the given segments with the given encoding parameters.
		The smallest possible QR Code version within the given range is automatically
		chosen for the output. Iff boostecl is true, then the ECC level of the result
		may be higher than the ecl argument if it can be done without increasing the
		version. The mask number is either between 0 to 7 (inclusive) to force that
		mask, or -1 to automatically choose an appropriate mask (which may be slow)."""
		
		if not (QrCode.MIN_VERSION <= minversion <= maxversion <= QrCode.MAX_VERSION) or not (-1 <= mask <= 7):
			raise ValueError("Invalid value")
		
		# Find the minimal version number to use
		for version in range(minversion, maxversion + 1):
			datacapacitybits: int = QrCode._get_num_data_codewords(version, ecl) * 8  # Number of data bits available
			datausedbits: Optional[int] = QrSegment.get_total_bits(segs, version)
			if (datausedbits is not None) and (datausedbits <= datacapacitybits):
				break  # This version number is found to be suitable
			if version >= maxversion:  # All versions in the range could not fit the given data
				msg: str = "Segment too long"
				if datausedbits is not None:
					msg = f"Data length = {datausedbits} bits, Max capacity = {datacapacitybits} bits"
				raise DataTooLongError(msg)
		assert datausedbits is not None
		
		# Increase the error correction level while the data still fits in the current version number
		for newecl in (QrCode.Ecc.MEDIUM, QrCode.Ecc.QUARTILE, QrCode.Ecc.HIGH):  # From low to high
			if boostecl and (datausedbits <= QrCode._get_num_data_codewords(version, newecl) * 8):
				ecl = newecl
		
		# Concatenate all segments to create the data bit string
		bb = _BitBuffer()
		for seg in segs:
			bb.append_bits(seg.get_mode().get_mode_bits(), 4)
			bb.append_bits(seg.get_num_chars(), seg.get_mode().num_char_count_bits(version))
			bb.extend(seg._bitdata)
		assert len(bb) == datausedbits
		
		# Add terminator and pad up to a byte if applicable
		datacapacitybits = QrCode._get_num_data_codewords(version, ecl) * 8
		assert len(bb) <= datacapacitybits
		bb.append_bits(0, min(4, datacapacitybits - len(bb)))
		bb.append_bits(0, -len(bb) % 8)  # Note: Python's modulo on negative numbers behaves better than C family languages
		assert len(bb) % 8 == 0
		
		# Pad with alternating bytes until data capacity is reached
		for padbyte in itertools.cycle((0xEC, 0x11)):
			if len(bb) >= datacapacitybits:
				break
			bb.append_bits(padbyte, 8)
		
		# Pack bits into bytes in big endian
		datacodewords = bytearray([0] * (len(bb) // 8))
		for (i, bit) in enumerate(bb):
			datacodewords[i >> 3] |= bit << (7 - (i & 7))
		
		# Create the QR Code object
		return QrCode(version, ecl, datacodewords, mask)
	
	
	# ---- Private fields ----
	
	# The version number of this QR Code, which is between 1 and 40 (inclusive).
	# This determines the size of this barcode.
	_version: int
	
	# The width and height of this QR Code, measured in modules, between
	# 21 and 177 (inclusive). This is equal to version * 4 + 17.
	_size: int
	
	# The error correction level used in this QR Code.
	_errcorlvl: QrCode.Ecc
	
	# The index of the mask pattern used in this QR Code, which is between 0 and 7 (inclusive).
	# Even if a QR Code is created with automatic masking requested (mask = -1),
	# the resulting object still has a mask value between 0 and 7.
	_mask: int
	
	# The modules of this QR Code (False = light, True = dark).
	# Immutable after constructor finishes. Accessed through get_module().
	_modules: list[list[bool]]
	
	# Indicates function modules that are not subjected to masking. Discarded when constructor finishes.
	_isfunction: list[list[bool]]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, version: int, errcorlvl: QrCode.Ecc, datacodewords: Union[bytes,Sequence[int]], msk: int) -> None:
		"""Creates a new QR Code with the given version number,
		error correction level, data codeword bytes, and mask number.
		This is a low-level API that most users should not use directly.
		A mid-level API is the encode_segments() function."""
		
		# Check scalar arguments and set fields
		if not (QrCode.MIN_VERSION <= version <= QrCode.MAX_VERSION):
			raise ValueError("Version value out of range")
		if not (-1 <= msk <= 7):
			raise ValueError("Mask value out of range")
		
		self._version = version
		self._size = version * 4 + 17
		self._errcorlvl = errcorlvl
		
		# Initialize both grids to be size*size arrays of Boolean false
		self._modules    = [[False] * self._size for _ in range(self._size)]  # Initially all light
		self._isfunction = [[False] * self._size for _ in range(self._size)]
		
		# Compute ECC, draw modules
		self._draw_function_patterns()
		allcodewords: bytes = self._add_ecc_and_interleave(bytearray(datacodewords))
		self._draw_codewords(allcodewords)
		
		# Do masking
		if msk == -1:  # Automatically choose best mask
			minpenalty: int = 1 << 32
			for i in range(8):
				self._apply_mask(i)
				self._draw_format_bits(i)
				penalty = self._get_penalty_score()
				if penalty < minpenalty:
					msk = i
					minpenalty = penalty
				self._apply_mask(i)  # Undoes the mask due to XOR
		assert 0 <= msk <= 7
		self._mask = msk
		self._apply_mask(msk)  # Apply the final choice of mask
		self._draw_format_bits(msk)  # Overwrite old format bits
		
		del self._isfunction
	
	
	# ---- Accessor methods ----
	
	def get_version(self) -> int:
		"""Returns this QR Code's version number, in the range [1, 40]."""
		return self._version
	
	def get_size(self) -> int:
		"""Returns this QR Code's size, in the range [21, 177]."""
		return self._size
	
	def get_error_correction_level(self) -> QrCode.Ecc:
		"""Returns this QR Code's error correction level."""
		return self._errcorlvl
	
	def get_mask(self) -> int:
		"""Returns this QR Code's mask, in the range [0, 7]."""
		return self._mask
	
	def get_module(self, x: int, y: int) -> bool:
		"""Returns the color of the module (pixel) at the given coordinates, which is False
		for light or True for dark. The top left corner has the coordinates (x=0, y=0).
		If the given coordinates are out of bounds, then False (light) is returned."""
		return (0 <= x < self._size) and (0 <= y < self._size) and self._modules[y][x]
	
	
	# ---- Private helper methods for constructor: Drawing function modules ----
	
	def _draw_function_patterns(self) -> None:
		"""Reads this object's version field, and draws and marks all function modules."""
		# Draw horizontal and vertical timing patterns
		for i in range(self._size):
			self._set_function_module(6, i, i % 2 == 0)
			self._set_function_module(i, 6, i % 2 == 0)
		
		# Draw 3 finder patterns (all corners except bottom right; overwrites some timing modules)
		self._draw_finder_pattern(3, 3)
		self._draw_finder_pattern(self._size - 4, 3)
		self._draw_finder_pattern(3, self._size - 4)
		
		# Draw numerous alignment patterns
		alignpatpos: list[int] = self._get_alignment_pattern_positions()
		numalign: int = len(alignpatpos)
		skips: Sequence[tuple[int,int]] = ((0, 0), (0, numalign - 1), (numalign - 1, 0))
		for i in range(numalign):
			for j in range(numalign):
				if (i, j) not in skips:  # Don't draw on the three finder corners
					self._draw_alignment_pattern(alignpatpos[i], alignpatpos[j])
		
		# Draw configuration data
		self._draw_format_bits(0)  # Dummy mask value; overwritten later in the constructor
		self._draw_version()
	
	
	def _draw_format_bits(self, mask: int) -> None:
		"""Draws two copies of the format bits (with its own error correction code)
		based on the given mask and this object's error correction level field."""
		# Calculate error correction code and pack bits
		data: int = self._errcorlvl.formatbits << 3 | mask  # errCorrLvl is uint2, mask is uint3
		rem: int = data
		for _ in range(10):
			rem = (rem << 1) ^ ((rem >> 9) * 0x537)
		bits: int = (data << 10 | rem) ^ 0x5412  # uint15
		assert bits >> 15 == 0
		
		# Draw first copy
		for i in range(0, 6):
			self._set_function_module(8, i, _get_bit(bits, i))
		self._set_function_module(8, 7, _get_bit(bits, 6))
		self._set_function_module(8, 8, _get_bit(bits, 7))
		self._set_function_module(7, 8, _get_bit(bits, 8))
		for i in range(9, 15):
			self._set_function_module(14 - i, 8, _get_bit(bits, i))
		
		# Draw second copy
		for i in range(0, 8):
			self._set_function_module(self._size - 1 - i, 8, _get_bit(bits, i))
		for i in range(8, 15):
			self._set_function_module(8, self._size - 15 + i, _get_bit(bits, i))
		self._set_function_module(8, self._size - 8, True)  # Always dark
	
	
	def _draw_version(self) -> None:
		"""Draws two copies of the version bits (with its own error correction code),
		based on this object's version field, iff 7 <= version <= 40."""
		if self._version < 7:
			return
		
		# Calculate error correction code and pack bits
		rem: int = self._version  # version is uint6, in the range [7, 40]
		for _ in range(12):
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		bits: int = self._version << 12 | rem  # uint18
		assert bits >> 18 == 0
		
		# Draw two copies
		for i in range(18):
			bit: bool = _get_bit(bits, i)
			a: int = self._size - 11 + i % 3
			b: int = i // 3
			self._set_function_module(a, b, bit)
			self._set_function_module(b, a, bit)
	
	
	def _draw_finder_pattern(self, x: int, y: int) -> None:
		"""Draws a 9*9 finder pattern including the border separator,
		with the center module at (x, y). Modules can be out of bounds."""
		for dy in range(-4, 5):
			for dx in range(-4, 5):
				xx, yy = x + dx, y + dy
				if (0 <= xx < self._size) and (0 <= yy < self._size):
					# Chebyshev/infinity norm
					self._set_function_module(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
	
	
	def _draw_alignment_pattern(self, x: int, y: int) -> None:
		"""Draws a 5*5 alignment pattern, with the center module
		at (x, y). All modules must be in bounds."""
		for dy in range(-2, 3):
			for dx in range(-2, 3):
				self._set_function_module(x + dx, y + dy, max(abs(dx), abs(dy)) != 1)
	
	
	def _set_function_module(self, x: int, y: int, isdark: bool) -> None:
		"""Sets the color of a module and marks it as a function module.
		Only used by the constructor. Coordinates must be in bounds."""
		assert type(isdark) is bool
		self._modules[y][x] = isdark
		self._isfunction[y][x] = True
	
	
	# ---- Private helper methods for constructor: Codewords and masking ----
	
	def _add_ecc_and_interleave(self, data: bytearray) -> bytes:
		"""Returns a new byte string representing the given data with the appropriate error correction
		codewords appended to it, based on this object's version and error correction level."""
		version: int = self._version
		assert len(data) == QrCode._get_num_data_codewords(version, self._errcorlvl)
		
		# Calculate parameter numbers
		numblocks: int = QrCode._NUM_ERROR_CORRECTION_BLOCKS[self._errcorlvl.ordinal][version]
		blockecclen: int = QrCode._ECC_CODEWORDS_PER_BLOCK  [self._errcorlvl.ordinal][version]
		rawcodewords: int = QrCode._get_num_raw_data_modules(version) // 8
		numshortblocks: int = numblocks - rawcodewords % numblocks
		shortblocklen: int = rawcodewords // numblocks
		
		# Split data into blocks and append ECC to each block
		blocks: list[bytes] = []
		rsdiv: bytes = QrCode._reed_solomon_compute_divisor(blockecclen)
		k: int = 0
		for i in range(numblocks):
			dat: bytearray = data[k : k + shortblocklen - blockecclen + (0 if i < numshortblocks else 1)]
			k += len(dat)
			ecc: bytes = QrCode._reed_solomon_compute_remainder(dat, rsdiv)
			if i < numshortblocks:
				dat.append(0)
			blocks.append(dat + ecc)
		assert k == len(data)
		
		# Interleave (not concatenate) the bytes from every block into a single sequence
		result = bytearray()
		for i in range(len(blocks[0])):
			for (j, blk) in enumerate(blocks):
				# Skip the padding byte in short blocks
				if (i != shortblocklen - blockecclen) or (j >= numshortblocks):
					result.append(blk[i])
		assert len(result) == rawcodewords
		return result
	
	
	def _draw_codewords(self, data: bytes) -> None:
		"""Draws the given sequence of 8-bit codewords (data and error correction) onto the entire
		data area of this QR Code. Function modules need to be marked off before this is called."""
		assert len(data) == QrCode._get_num_raw_data_modules(self._version) // 8
		
		i: int = 0  # Bit index into the data
		# Do the funny zigzag scan
		for right in range(self._size - 1, 0, -2):  # Index of right column in each column pair
			if right <= 6:
				right -= 1
			for vert in range(self._size):  # Vertical counter
				for j in range(2):
					x: int = right - j  # Actual x coordinate
					upward: bool = (right + 1) & 2 == 0
					y: int = (self._size - 1 - vert) if upward else vert  # Actual y coordinate
					if (not self._isfunction[y][x]) and (i < len(data) * 8):
						self._modules[y][x] = _get_bit(data[i >> 3], 7 - (i & 7))
						i += 1
					# If this QR Code has any remainder bits (0 to 7), they were assigned as
					# 0/false/light by the constructor and are left unchanged by this method
		assert i == len(data) * 8
	
	
	def _apply_mask(self, mask: int) -> None:
		"""XORs the codeword modules in this QR Code with the given mask pattern.
		The function modules must be marked and the codeword bits must be drawn
		before masking. Due to the arithmetic of XOR, calling _apply_mask() with
		the same mask value a second time will undo the mask. A final well-formed
		QR Code needs exactly one (not zero, two, etc.) mask applied."""
		if not (0 <= mask <= 7):
			raise ValueError("Mask value out of range")
		masker: collections.abc.Callable[[int,int],int] = QrCode._MASK_PATTERNS[mask]
		for y in range(self._size):
			for x in range(self._size):
				self._modules[y][x] ^= (masker(x, y) == 0) and (not self._isfunction[y][x])
	
	
	def _get_penalty_score(self) -> int:
		"""Calculates and returns the penalty score based on state of this QR Code's current modules.
		This is used by the automatic mask choice algorithm to find the mask pattern that yields the lowest score."""
		result: int = 0
		size: int = self._size
		modules: list[list[bool]] = self._modules
		
		# Adjacent modules in row having same color, and finder-like patterns
		for y in range(size):
			runcolor: bool = False
			runx: int = 0
			runhistory = collections.deque([0] * 7, 7)
			for x in range(size):
				if modules[y][x] == runcolor:
					runx += 1
					if runx == 5:
						result += QrCode._PENALTY_N1
					elif runx > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runx, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runx = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runx, runhistory) * QrCode._PENALTY_N3
		# Adjacent modules in column having same color, and finder-like patterns
		for x in range(size):
			runcolor = False
			runy: int = 0
			runhistory = collections.deque([0] * 7, 7)
			for y in range(size):
				if modules[y][x] == runcolor:
					runy += 1
					if runy == 5:
						result += QrCode._PENALTY_N1
					elif runy > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runy, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runy = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runy, runhistory) * QrCode._PENALTY_N3
		
		# 2*2 blocks of modules having same color
		for y in range(size - 1):
			for x in range(size - 1):
				if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
					result += QrCode._PENALTY_N2
		
		# Balance of dark and light modules
		dark: int = sum((1 if cell else 0) for row in modules for cell in row)
		total: int = size**2  # Note that size is odd, so dark/total != 1/2
		# Compute the smallest integer k >= 0 such that (45-5k)% <= dark/total <= (55+5k)%
		k: int = (abs(dark * 20 - total * 10) + total - 1) // total - 1
		assert 0 <= k <= 9
		result += k * QrCode._PENALTY_N4
		assert 0 <= result <= 2568888  # Non-tight upper bound based on default values of PENALTY_N1, ..., N4
		return result
	
	
	# ---- Private helper functions ----
	
	def _get_alignment_pattern_positions(self) -> list[int]:
		"""Returns an ascending list of positions of alignment patterns for this version number.
		Each position is in the range [0,177), and are used on both the x and y axes.
		This could be implemented as lookup table of 40 variable-length lists of integers."""
		if self._version == 1:
			return []
		else:
			numalign: int = self._version // 7 + 2
			step: int = (self._version * 8 + numalign * 3 + 5) // (numalign * 4 - 4) * 2
			result: list[int] = [(self._size - 7 - i * step) for i in range(numalign - 1)] + [6]
			return list(reversed(result))
	
	
	@staticmethod
	def _get_num_raw_data_modules(ver: int) -> int:
		"""Returns the number of data bits that can be stored in a QR Code of the given version number, after
		all function modules are excluded. This includes remainder bits, so it might not be a multiple of 8.
		The result is in the range [208, 29648]. This could be implemented as a 40-entry lookup table."""
		if not (QrCode.MIN_VERSION <= ver <= QrCode.MAX_VERSION):
			raise ValueError("Version number out of range")
		result: int = (16 * ver + 128) * ver + 64
		if ver >= 2:
			numalign: int = ver // 7 + 2
			result -= (25 * numalign - 10) * numalign - 55
			if ver >= 7:
				result -= 36
		assert 208 <= result <= 29648
		return result
	
	
	@staticmethod
	def _get_num_data_codewords(ver: int, ecl: QrCode.Ecc) -> int:
		"""Returns the number of 8-bit data (i.e. not error correction) codewords contained in any
		QR Code of the given version number and error correction level, with remainder bits discarded.
		This stateless pure function could be implemented as a (40*4)-cell lookup table."""
		return QrCode._get_num_raw_data_modules(ver) // 8 \
			- QrCode._ECC_CODEWORDS_PER_BLOCK    [ecl.ordinal][ver] \
			* QrCode._NUM_ERROR_CORRECTION_BLOCKS[ecl.ordinal][ver]
	
	
	@staticmethod
	def _reed_solomon_compute_divisor(degree: int) -> bytes:
		"""Returns a Reed-Solomon ECC generator polynomial for the given degree. This could be
		implemented as a lookup table over all possible parameter values, instead of as an algorithm."""
		if not (1 <= degree <= 255):
			raise ValueError("Degree out of range")
		# Polynomial coefficients are stored from highest to lowest power, excluding the leading term which is always 1.
		# For example the polynomial x^3 + 255x^2 + 8x + 93 is stored as the uint8 array [255, 8, 93].
		result = bytearray([0] * (degree - 1) + [1])  # Start off with the monomial x^0
		
		# Compute the product polynomial (x - r^0) * (x - r^1) * (x - r^2) * ... * (x - r^{degree-1}),
		# and drop the highest monomial term which is always 1x^degree.
		# Note that r = 0x02, which is a generator element of this field GF(2^8/0x11D).
		root: int = 1
		for _ in range(degree):  # Unused variable i
			# Multiply the current product by (x - r^i)
			for j in range(degree):
				result[j] = QrCode._reed_solomon_multiply(result[j], root)
				if j + 1 < degree:
					result[j] ^= result[j + 1]
			root = QrCode._reed_solomon_multiply(root, 0x02)
		return result
	
	
	@staticmethod
	def _reed_solomon_compute_remainder(data: bytes, divisor: bytes) -> bytes:
		"""Returns the Reed-Solomon error correction codeword for the given data and divisor polynomials."""
		result = bytearray([0] * len(divisor))
		for b in data:  # Polynomial division
			factor: int = b ^ result.pop(0)
			result.append(0)
			for (i, coef) in enumerate(divisor):
				result[i] ^= QrCode._reed_solomon_multiply(coef, factor)
		return result
	
	
	@staticmethod
	def _reed_solomon_multiply(x: int, y: int) -> int:
		"""Returns the product of the two given field elements modulo GF(2^8/0x11D). The arguments and result
		are unsigned 8-bit integers. This could be implemented as a lookup table of 256*256 entries of uint8."""
		if (x >> 8 != 0) or (y >> 8 != 0):
			raise ValueError("Byte out of range")
		# Russian peasant multiplication
		z: int = 0
		for i in reversed(range(8)):
			z = (z << 1) ^ ((z >> 7) * 0x11D)
			z ^= ((y >> i) & 1) * x
		assert z >> 8 == 0
		return z
	
	
	def _finder_penalty_count_patterns(self, runhistory: collections.deque[int]) -> int:
		"""Can only be called immediately after a light run is added, and
		returns either 0, 1, or 2. A helper function for _get_penalty_score()."""
		n: int = runhistory[1]
		assert n <= self._size * 3
		core: bool = n > 0 and (runhistory[2] == runhistory[4] == runhistory[5] == n) and runhistory[3] == n * 3
		return (1 if (core and runhistory[0] >= n * 4 and runhistory[6] >= n) else 0) \
		     + (1 if (core and runhistory[6] >= n * 4 and runhistory[0] >= n) else 0)
	
	
	def _finder_penalty_terminate_and_count(self, currentruncolor: bool, currentrunlength: int, runhistory: collections.deque[int]) -> int:
		"""Must be called at the end of a line (row or column) of modules. A helper function for _get_penalty_score()."""
		if currentruncolor:  # Terminate dark run
			self._finder_penalty_add_history(currentrunlength, runhistory)
			currentrunlength = 0
		currentrunlength += self._size  # Add light border to final run
		self._finder_penalty_add_history(currentrunlength, runhistory)
		return self._finder_penalty_count_patterns(runhistory)
	
	
	def _finder_penalty_add_history(self, currentrunlength: int, runhistory: collections.deque[int]) -> None:
		if runhistory[0] == 0:
			currentrunlength += self._size  # Add light border to initial run
		runhistory.appendleft(currentrunlength)
	
	
	# ---- Constants and tables ----
	
	MIN_VERSION: int =  1  # The minimum version number supported in the QR Code Model 2 standard
	MAX_VERSION: int = 40  # The maximum version number supported in the QR Code Model 2 standard
	
	# For use in _get_penalty_score(), when evaluating which mask is best.
	_PENALTY_N1: int =  3
	_PENALTY_N2: int =  3
	_PENALTY_N3: int = 40
	_PENALTY_N4: int = 10
	
	_ECC_CODEWORDS_PER_BLOCK: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1,  7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Low
		(-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),  # Medium
		(-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Quartile
		(-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30))  # High
	
	_NUM_ERROR_CORRECTION_BLOCKS: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8,  8,  9,  9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),  # Low
		(-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5,  5,  8,  9,  9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),  # Medium
		(-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8,  8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),  # Quartile
		(-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81))  # High
	
	_MASK_PATTERNS: Sequence[collections.abc.Callable[[int,int],int]] = (
		(lambda x, y:  (x + y) % 2                  ),
		(lambda x, y:  y % 2                        ),
		(lambda x, y:  x % 3                        ),
		(lambda x, y:  (x + y) % 3                  ),
		(lambda x, y:  (x // 3 + y // 2) % 2        ),
		(lambda x, y:  x * y % 2 + x * y % 3        ),
		(lambda x, y:  (x * y % 2 + x * y % 3) % 2  ),
		(lambda x, y:  ((x + y) % 2 + x * y % 3) % 2),
	)
	
	
	# ---- Public helper enumeration ----
	
	class Ecc:
		ordinal: int  # (Public) In the range 0 to 3 (unsigned 2-bit integer)
		formatbits: int  # (Package-private) In the range 0 to 3 (unsigned 2-bit integer)
		
		"""The error correction level in a QR Code symbol. Immutable."""
		# Private constructor
		def __init__(self, i: int, fb: int) -> None:
			self.ordinal = i
			self.formatbits = fb
		
		# Placeholders
		LOW     : QrCode.Ecc
		MEDIUM  : QrCode.Ecc
		QUARTILE: QrCode.Ecc
		HIGH    : QrCode.Ecc
	
	# Public constants. Create them outside the class.
	Ecc.LOW      = Ecc(0, 1)  # The QR Code can tolerate about  7% erroneous codewords
	Ecc.MEDIUM   = Ecc(1, 0)  # The QR Code can tolerate about 15% erroneous codewords
	Ecc.QUARTILE = Ecc(2, 3)  # The QR Code can tolerate about 25% erroneous codewords
	Ecc.HIGH     = Ecc(3, 2)  # The QR Code can tolerate about 30% erroneous codewords



# ---- Data segment class ----

class QrSegment:
	"""A segment of character/binary/control data in a QR Code symbol.
	Instances of this class are immutable.
	The mid-level way to create a segment is to take the payload data
	and call a static factory function such as QrSegment.make_numeric().
	The low-level way to create a segment is to custom-make the bit buffer
	and call the QrSegment() constructor with appropriate values.
	This segment class imposes no length restrictions, but QR Codes have restrictions.
	Even in the most favorable conditions, a QR Code can only hold 7089 characters of data.
	Any segment longer than this is meaningless for the purpose of generating QR Codes."""
	
	# ---- Static factory functions (mid level) ----
	
	@staticmethod
	def make_bytes(data: Union[bytes,Sequence[int]]) -> QrSegment:
		"""Returns a segment representing the given binary data encoded in byte mode.
		All input byte lists are acceptable. Any text string can be converted to
		UTF-8 bytes (s.encode("UTF-8")) and encoded as a byte mode segment."""
		bb = _BitBuffer()
		for b in data:
			bb.append_bits(b, 8)
		return QrSegment(QrSegment.Mode.BYTE, len(data), bb)
	
	
	@staticmethod
	def make_numeric(digits: str) -> QrSegment:
		"""Returns a segment representing the given string of decimal digits encoded in numeric mode."""
		if not QrSegment.is_numeric(digits):
			raise ValueError("String contains non-numeric characters")
		bb = _BitBuffer()
		i: int = 0
		while i < len(digits):  # Consume up to 3 digits per iteration
			n: int = min(len(digits) - i, 3)
			bb.append_bits(int(digits[i : i + n]), n * 3 + 1)
			i += n
		return QrSegment(QrSegment.Mode.NUMERIC, len(digits), bb)
	
	
	@staticmethod
	def make_alphanumeric(text: str) -> QrSegment:
		"""Returns a segment representing the given text string encoded in alphanumeric mode.
		The characters allowed are: 0 to 9, A to Z (uppercase only), space,
		dollar, percent, asterisk, plus, hyphen, period, slash, colon."""
		if not QrSegment.is_alphanumeric(text):
			raise ValueError("String contains unencodable characters in alphanumeric mode")
		bb = _BitBuffer()
		for i in range(0, len(text) - 1, 2):  # Process groups of 2
			temp: int = QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i]] * 45
			temp += QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i + 1]]
			bb.append_bits(temp, 11)
		if len(text) % 2 > 0:  # 1 character remaining
			bb.append_bits(QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[-1]], 6)
		return QrSegment(QrSegment.Mode.ALPHANUMERIC, len(text), bb)
	
	
	@staticmethod
	def make_segments(text: str) -> list[QrSegment]:
		"""Returns a new mutable list of zero or more segments to represent the given Unicode text string.
		The result may use various segment modes and switch modes to optimize the length of the bit stream."""
		
		# Select the most efficient segment encoding automatically
		if text == "":
			return []
		elif QrSegment.is_numeric(text):
			return [QrSegment.make_numeric(text)]
		elif QrSegment.is_alphanumeric(text):
			return [QrSegment.make_alphanumeric(text)]
		else:
			return [QrSegment.make_bytes(text.encode("UTF-8"))]
	
	
	# Tests whether the given string can be encoded as a segment in numeric mode.
	# A string is encodable iff each character is in the range 0 to 9.
	@staticmethod
	def is_numeric(text: str) -> bool:
		return QrSegment._NUMERIC_REGEX.fullmatch(text) is not None
	
	
	# Tests whether the given string can be encoded as a segment in alphanumeric mode.
	# A string is encodable iff each character is in the following set: 0 to 9, A to Z
	# (uppercase only), space, dollar, percent, asterisk, plus, hyphen, period, slash, colon.
	@staticmethod
	def is_alphanumeric(text: str) -> bool:
		return QrSegment._ALPHANUMERIC_REGEX.fullmatch(text) is not None
	
	
	# ---- Private fields ----
	
	# The mode indicator of this segment. Accessed through get_mode().
	_mode: QrSegment.Mode
	
	# The length of this segment's unencoded data. Measured in characters for
	# numeric/alphanumeric/kanji mode, bytes for byte mode, and 0 for ECI mode.
	# Always zero or positive. Not the same as the data's bit length.
	# Accessed through get_num_chars().
	_numchars: int
	
	# The data bits of this segment. Accessed through get_data().
	_bitdata: list[int]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, mode: QrSegment.Mode, numch: int, bitdata: Sequence[int]) -> None:
		"""Creates a new QR Code segment with the given attributes and data.
		The character count (numch) must agree with the mode and the bit buffer length,
		but the constraint isn't checked. The given bit buffer is cloned and stored."""
		if numch < 0:
			raise ValueError()
		self._mode = mode
		self._numchars = numch
		self._bitdata = list(bitdata)  # Make defensive copy
	
	
	# ---- Accessor methods ----
	
	def get_mode(self) -> QrSegment.Mode:
		"""Returns the mode field of this segment."""
		return self._mode
	
	def get_num_chars(self) -> int:
		"""Returns the character count field of this segment."""
		return self._numchars
	
	def get_data(self) -> list[int]:
		"""Returns a new copy of the data bits of this segment."""
		return list(self._bitdata)  # Make defensive copy
	
	
	# Package-private function
	@staticmethod
	def get_total_bits(segs: Sequence[QrSegment], version: int) -> Optional[int]:
		"""Calculates the number of bits needed to encode the given segments at
		the given version. Returns a non-negative number if successful. Otherwise
		returns None if a segment has too many characters to fit its length field."""
		result = 0
		for seg in segs:
			ccbits: int = seg.get_mode().num_char_count_bits(version)
			if seg.get_num_chars() >= (1 << ccbits):
				return None  # The segment's length doesn't fit the field's bit width
			result += 4 + ccbits + len(seg._bitdata)
		return result
	
	
	# ---- Constants ----
	
	# Describes precisely all strings that are encodable in numeric mode.
	_NUMERIC_REGEX: re.Pattern[str] = re.compile(r"[0-9]*")
	
	# Describes precisely all strings that are encodable in alphanumeric mode.
	_ALPHANUMERIC_REGEX: re.Pattern[str] = re.compile(r"[A-Z0-9 $%*+./:-]*")
	
	# Dictionary of "0"->0, "A"->10, "$"->37, etc.
	_ALPHANUMERIC_ENCODING_TABLE: dict[str,int] = {ch: i for (i, ch) in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:")}
	
	
	# ---- Public helper enumeration ----
	
	class Mode:
		"""Describes how a segment's data bits are interpreted. Immutable."""
		
		_modebits: int  # The mode indicator bits, which is a uint4 value (range 0 to 15)
		_charcounts: tuple[int,int,int]  # Number of character count bits for three different version ranges
		
		# Private constructor
		def __init__(self, modebits: int, charcounts: tuple[int,int,int]):
			self._modebits = modebits
			self._charcounts = charcounts
		
		# Package-private method
		def get_mode_bits(self) -> int:
			"""Returns an unsigned 4-bit integer value (range 0 to 15) representing the mode indicator bits for this mode object."""
			return self._modebits
		
		# Package-private method
		def num_char_count_bits(self, ver: int) -> int:
			"""Returns the bit width of the character count field for a segment in this mode
			in a QR Code at the given version number. The result is in the range [0, 16]."""
			return self._charcounts[(ver + 7) // 17]
		
		# Placeholders
		NUMERIC     : QrSegment.Mode
		ALPHANUMERIC: QrSegment.Mode
		BYTE        : QrSegment.Mode
	
	# Public constants. Create them outside the class.
	Mode.NUMERIC      = Mode(0x1, (10, 12, 14))
	Mode.ALPHANUMERIC = Mode(0x2, ( 9, 11, 13))
	Mode.BYTE         = Mode(0x4, ( 8, 16, 16))



# ---- Private helper class ----

class _BitBuffer(list[int]):
	"""An appendable sequence of bits (0s and 1s). Mainly used by QrSegment."""
	
	def append_bits(self, val: int, n: int) -> None:
		"""Appends the given number of low-order bits of the given
		value to this buffer. Requires n >= 0 and 0 <= val < 2^n."""
		if (n < 0) or (val >> n != 0):
			raise ValueError("Value out of range")
		self.extend(((val >> i) & 1) for i in reversed(range(n)))


def _get_bit(x: int, i: int) -> bool:
	"""Returns true iff the i'th bit of x is set to 1."""
	return (x >> i) & 1 != 0



class DataTooLongError(ValueError):
	"""Raised when the supplied text does not fit in any QR Code version (up to
	version 40, the format's maximum size) -- QRVaultLink splits data into
	parts small enough never to reach this limit."""
	pass



# ===========================================================================
# QRVaultLink engine
# ===========================================================================

# ---------------------------------------------------------------------------
# Folders
# ---------------------------------------------------------------------------

def _app_data_dir() -> str:
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = _app_data_dir()
QR_DIR = os.path.join(APP_DIR, 'qrcodes')          # one sub-folder per created QR set
RECEIVED_DIR = os.path.join(APP_DIR, 'received')   # files and texts recovered from QR / PNG
PNG_DIR = os.path.join(APP_DIR, 'png')             # suggested place for pictures with a hidden message
LOG_DIR = os.path.join(APP_DIR, 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'qrvaultlink_audit.log')


# Lightning donation address (same as SonarLink 2.0 and File Secure Suite) and its
# QR code, precomputed so no QR library is needed. Verified to decode to the address.
CREDITS_LNURL = ('lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhw'
                 'm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq')
CREDITS_QR_MATRIX = (
    '11111110001010100001110100001011101111111', '10000010010000000010000001011110001000001',
    '10111010111000000001111110101000101011101', '10111010111010101011100001111100001011101',
    '10111010110101110011011101100011101011101', '10000010101011010110001011110100001000001',
    '11111110101010101010101010101010101111111', '00000000110010001001011100011011000000000',
    '10111110011010010101101101010111101111100', '00010100010000010011010110101001011111111',
    '11001010110011001100000010110010000010000', '10000000110111010000110110100000010001010',
    '01001111001111010100101101110100100000111', '11001001001110100001100101101001111110001',
    '10111010111000011100110000111000101001000', '00011101110000000011010010111010010111010',
    '10010011000100100100000001001101110001111', '00101100000101000101111111101111101111011',
    '10001011111000001100100010010110000000100', '11110101111001000110111000010000100010011',
    '11010011111100010000001011100100100101110', '10000100111110011111111101101101111110111',
    '11011011100000101110110010011010110101100', '00101000000000001001011000001011001010010',
    '11110010000101100101001011111101100101111', '10100000001000100001110101001011101111111',
    '11001111001110001000011010011110011100100', '01001101110110110010010010011010111001000',
    '10000111110110011100001101110110100101110', '11110000001000001011100100001001011110011',
    '10100011110001110100010011011000010010100', '10010101011111101000110100111000100010011',
    '10111110111111101100100011000100111111101', '00000000100111111001111100101011100011001',
    '11111110000100100010000010110001101010010', '10000010100010110001010010110001100011010',
    '10111010111011011010001001001100111110111', '10111010111111011101101100101010000101011',
    '10111010101000101000111011110101011110100', '10000010010001011010011110110000100111010',
    '11111110100111010000101111111101000110100',
)


# --- File protections, copied unchanged from File Secure Suite core 1.1.1 ---------
# Symlinks and Windows reparse points are refused; folders and files get owner-only
# permissions (on Windows a protected DACL: only the current user and LocalSystem).
# If the protection cannot be applied the operation fails ("fail closed").

IS_WINDOWS = platform.system() == 'Windows'


def reject_links(path):
    """Reject symlinks and Windows reparse points in existing path components."""
    candidate = Path(os.path.abspath(path))
    for part in (candidate, *candidate.parents):
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Links are not accepted here. Choose the original file or folder.')

def protect_path(path, create_file=False):
    """Apply owner-only permissions; fail closed if protection cannot be set.

    Windows uses a protected DACL granting full control only to the current
    process user and LocalSystem. Administrative takeover remains possible.
    """
    reject_links(path)
    if not IS_WINDOWS:
        if create_file:
            return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        return
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    advapi.SetFileSecurityW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    sid_text = wintypes.LPWSTR()
    descriptor = ctypes.c_void_p()
    try:
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise ctypes.WinError(ctypes.get_last_error())
        info = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(token, 1, info, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
        sid = ctypes.cast(info, ctypes.POINTER(ctypes.c_void_p))[0]
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        inherit = 'OICI' if os.path.isdir(path) else ''
        sddl = f'D:P(A;{inherit};FA;;;{sid_text.value})(A;{inherit};FA;;;SY)'
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if create_file:
            # Apply the DACL at creation: no interval with inherited permissions.
            import msvcrt
            class SecurityAttributes(ctypes.Structure):
                _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p),
                            ('inherit_handle', wintypes.BOOL)]
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            kernel.CreateFileW.restype = wintypes.HANDLE
            handle = kernel.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except Exception:
                kernel.CloseHandle(handle)
                raise
        if not advapi.SetFileSecurityW(str(path), 0x80000004, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if sid_text:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        if token:
            kernel.CloseHandle(token)

def ensure_private_directory(path):
    reject_links(path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    protect_path(path)

def read_limited(path, limit):
    reject_links(path)
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f'Input must be a regular file no larger than {limit} bytes')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Input changed or exceeds size limit')
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Input exceeds size limit')
        return data


def safe_display(value: str) -> str:
    """Escape terminal controls without modifying saved/copied plaintext."""
    return ''.join(c if c.isprintable() or c in '\n\t' else '\\x%02x' % ord(c)
                   for c in value).replace('\r', '\\r')

# --- end of the File Secure Suite code ------------------------------------------


def open_folder(path: str):
    ensure_private_directory(path)
    QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path)))


def write_atomic(path: str, data: bytes):
    """Same as File Secure Suite: an owner-only temporary file in the same folder,
    written and flushed to disk, then renamed into place. Links are refused."""
    path = os.path.abspath(path)
    reject_links(path)
    directory = os.path.dirname(path)
    ensure_private_directory(directory)
    candidate = os.path.join(directory, '.qv-' + secrets.token_hex(16) + '.tmp')
    try:
        fd = protect_path(candidate, create_file=True)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        reject_links(path)
        os.replace(candidate, path)
        candidate = None
    finally:
        if candidate:
            try:
                info = os.lstat(candidate)
                if stat.S_ISREG(info.st_mode):
                    os.unlink(candidate)
            except OSError:
                pass


def unique_path(directory: str, filename: str) -> str:
    base, ext = os.path.splitext(filename)
    candidate = os.path.join(directory, filename)
    n = 1
    while os.path.lexists(candidate):
        candidate = os.path.join(directory, f'{base} ({n}){ext}')
        n += 1
    return candidate


def timestamp() -> str:
    """Same format File Secure Suite uses in its file names."""
    return datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')


def human_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f'{n / (1024 * 1024):.1f} MB'
    if n >= 1024:
        return f'{n / 1024:.1f} KB'
    return f'{n} bytes'


# ---------------------------------------------------------------------------
# Audit log (metadata only)
# ---------------------------------------------------------------------------

LOG_READ_LIMIT = 4 * 1024 * 1024

_LOG_REASONS = (   # failure details are logged as fixed categories, never as free text
    ('encrypted with keys', 'keys not supported'),
    ('attached files', 'not supported here'),
    ('private key', 'private key blocked'),
    ('limit', 'too large'),
    ('too large', 'too large'),
    ('is empty', 'empty input'),
    ('could not read', 'file read error'),
    ('wrong password', 'wrong password'),
    ('public key (rsa)', 'keys not supported'),
    ('file secure suite', 'not supported here'),
    ('earlier qrvaultlink', 'older format'),
    ('4096 to 8192', 'invalid key'),
    ('do not match', 'passwords do not match'),
    ('password', 'password problem'),
    ('programs and scripts', 'blocked file type'),
    ('missing', 'incomplete set'),
    ('integrity', 'integrity check failed'),
    ('damaged', 'damaged data'),
    ('no qr', 'no qr found'),
    ('reader is installed', 'qr reader missing'),
    ('picture', 'cover picture problem'),
    ('no hidden', 'no hidden data'),
)


def log_reason(message: str) -> str:
    """A fixed category for an error message: no paths, file names or other free text
    reach the audit log."""
    text = str(message).lower()
    for needle, reason in _LOG_REASONS:
        if needle in text:
            return reason
    return 'error'


def log_operation(operation: str, data_type: str, status: str,
                  fingerprint: str = '', detail: str = ''):
    """Privacy-minimised entry (no content, passwords, names or paths), written as in
    File Secure Suite: control characters escaped, links refused, owner-only file,
    flushed to disk."""
    try:
        ensure_private_directory(LOG_DIR)
        fields = [datetime.datetime.now().isoformat(timespec='seconds'),
                  operation, data_type, status, fingerprint, detail]
        line = ' | '.join(
            safe_display(str(v)).replace('\n', '\\n').replace('\t', '\\t')
                .replace('|', '\\|')[:200]
            for v in fields) + '\n'
        reject_links(LOG_FILE)
        try:
            fd = protect_path(LOG_FILE, create_file=True)
        except FileExistsError:
            protect_path(LOG_FILE)
            fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        pass  # logging is best-effort and never blocks an operation


def get_audit_log() -> str:
    try:
        data = read_limited(LOG_FILE, LOG_READ_LIMIT)
        return data.decode('utf-8', errors='replace') or 'No operations recorded yet.'
    except FileNotFoundError:
        return 'No operations recorded yet.'
    except (OSError, ValueError) as e:
        return f"Could not read the audit log. {e}"


# ---------------------------------------------------------------------------
# Keys (read only - QRVaultLink never creates keys)
# ---------------------------------------------------------------------------

MAX_KEY_FILE_SIZE = 16 * 1024


class VaultError(Exception):
    """An error with a message meant for the user."""


# ---------------------------------------------------------------------------
# FSS3 containers, password mode (internal copy, byte-compatible with
# File Secure Suite 3 and FSS3 Mobile: same code as fss_core 2.1.0)
# ---------------------------------------------------------------------------
#
# Argon2id -> HKDF-SHA-256 -> AES-256-GCM. Byte layout (big-endian); every
# byte before the ciphertext is AES-GCM associated data:
#   magic "FSS3" (4) | version 0x01 (1) | mode 0x01 password (1) |
#   suite 0x01 (1) | content type (1) | password kind (1) |
#   Argon2id memory KiB (4) | passes (1) | lanes (1) | salt (16) |
#   check value (16) | nonce (12) | AES-256-GCM ciphertext + tag (16)
# Content types used here: 0x01 text (UTF-8), 0x02 file (name | 0x00 | bytes).
# Containers made with keys (File Secure Suite) or holding a key or a message
# with attachments are recognised and sent to File Secure Suite.

import math
import hmac
import unicodedata
from dataclasses import dataclass, field as _dc_field
from typing import List, Tuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FSS3_MAGIC = b"FSS3"
FSS3_FORMAT_VERSION = 1
MODE_PASSWORD = 0x01
MODE_KEYS = 0x02
SUITE_PASSWORD_V1 = 0x01
SUITE_KEYS_V1 = 0x02
_SUITE_FOR_MODE = {MODE_PASSWORD: SUITE_PASSWORD_V1, MODE_KEYS: SUITE_KEYS_V1}

CONTENT_TEXT = 0x01
CONTENT_FILE = 0x02
CONTENT_PRIVATE_KEY = 0x03
CONTENT_PUBLIC_KEY = 0x04
CONTENT_MESSAGE = 0x05
_CONTENT_TYPES = (CONTENT_TEXT, CONTENT_FILE, CONTENT_PRIVATE_KEY, CONTENT_PUBLIC_KEY,
                  CONTENT_MESSAGE)
_APP_CONTENT_TYPES = (CONTENT_TEXT, CONTENT_FILE)   # what this application opens

PASSWORD_FREE = 0x01        # used exactly as typed (after Unicode NFC)
PASSWORD_PASSPHRASE = 0x02  # generated passphrase: case/space tolerant
_PASSWORD_KINDS = (PASSWORD_FREE, PASSWORD_PASSPHRASE)

ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PASSES = 3
ARGON2_LANES = 4
ARGON2_MEMORY_RANGE = (19 * 1024, 128 * 1024)
ARGON2_PASSES_RANGE = (2, 6)
ARGON2_LANES_RANGE = (1, 4)

SALT_SIZE = 16
CHECK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
PASSPHRASE_WORDS = 6
PASSPHRASE_SEPARATOR = "-"
GENERATED_CHARACTERS_LENGTH = 12
_PRINTABLE_ASCII = "".join(chr(c) for c in range(33, 127))  # 94 symbols
GENERATED_CHARACTERS_BITS = round(GENERATED_CHARACTERS_LENGTH * math.log2(len(_PRINTABLE_ASCII)), 1)
WEAK_BELOW_BITS = 50
STRONG_FROM_BITS = 70

FSS3_MAX_TEXT_SIZE = 1024 * 1024
FSS3_MAX_FILE_SIZE = 1024 * 1024 * 1024
FSS3_MAX_FILE_NAME_BYTES = 255

_COMMON = struct.Struct(">4sBBBB")        # magic, version, mode, suite, content type
_PASSWORD_BLOCK = struct.Struct(">BIBB")  # kind, memory KiB, passes, lanes
HEADER_SIZE_PASSWORD = _COMMON.size + _PASSWORD_BLOCK.size + SALT_SIZE + CHECK_SIZE + NONCE_SIZE
FSS3_OVERHEAD = HEADER_SIZE_PASSWORD + TAG_SIZE   # 75 bytes around the content
_MAX_PLAINTEXT = {
    CONTENT_TEXT: FSS3_MAX_TEXT_SIZE,
    CONTENT_FILE: FSS3_MAX_FILE_SIZE + FSS3_MAX_FILE_NAME_BYTES + 1,
}
MAX_FSS3_CONTAINER = HEADER_SIZE_PASSWORD + max(_MAX_PLAINTEXT.values()) + TAG_SIZE


class FSS3Error(VaultError):
    """Base class of every FSS3 error. Messages are safe to show to the user."""


class UnsupportedFormatError(FSS3Error):
    """Not an FSS3 container, or a version, mode or parameter not accepted here."""


class PasswordPolicyError(FSS3Error):
    """The password breaks the 12-128 characters rule."""


class WrongSecretError(FSS3Error):
    """The password does not open this container."""


class DamagedDataError(FSS3Error):
    """Right password, but the content is damaged or has been altered."""


# ---------------------------------------------------------------------------
# Word list: EFF large word list (Joseph Bonneau, EFF, 2016; CC BY 3.0 US,
# https://www.eff.org/dice) without the four hyphenated words drop-down,
# felt-tip, t-shirt, yo-yo. 7772 words.
# ---------------------------------------------------------------------------
_WORDLIST_TEXT = """\
abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion
abrasive abreast abridge abroad abruptly absence absentee absently absinthe
absolute absolve abstain abstract absurd accent acclaim acclimate accompany
account accuracy accurate accustom acetone achiness aching acid acorn
acquaint acquire acre acrobat acronym acting action activate activator
active activism activist activity actress acts acutely acuteness aeration
aerobics aerosol aerospace afar affair affected affecting affection
affidavit affiliate affirm affix afflicted affluent afford affront aflame
afloat aflutter afoot afraid afterglow afterlife aftermath aftermost
afternoon aged ageless agency agenda agent aggregate aghast agile agility
aging agnostic agonize agonizing agony agreeable agreeably agreed agreeing
agreement aground ahead ahoy aide aids aim ajar alabaster alarm albatross
album alfalfa algebra algorithm alias alibi alienable alienate aliens alike
alive alkaline alkalize almanac almighty almost aloe aloft aloha alone
alongside aloof alphabet alright although altitude alto aluminum alumni
always amaretto amaze amazingly amber ambiance ambiguity ambiguous ambition
ambitious ambulance ambush amendable amendment amends amenity amiable
amicably amid amigo amino amiss ammonia ammonium amnesty amniotic among
amount amperage ample amplifier amplify amply amuck amulet amusable amused
amusement amuser amusing anaconda anaerobic anagram anatomist anatomy anchor
anchovy ancient android anemia anemic aneurism anew angelfish angelic anger
angled angler angles angling angrily angriness anguished angular animal
animate animating animation animator anime animosity ankle annex annotate
announcer annoying annually annuity anointer another answering antacid
antarctic anteater antelope antennae anthem anthill anthology antibody
antics antidote antihero antiquely antiques antiquity antirust antitoxic
antitrust antiviral antivirus antler antonym antsy anvil anybody anyhow
anymore anyone anyplace anything anytime anyway anywhere aorta apache
apostle appealing appear appease appeasing appendage appendix appetite
appetizer applaud applause apple appliance applicant applied apply appointee
appraisal appraiser apprehend approach approval approve apricot april apron
aptitude aptly aqua aqueduct arbitrary arbitrate ardently area arena
arguable arguably argue arise armadillo armband armchair armed armful
armhole arming armless armoire armored armory armrest army aroma arose
around arousal arrange array arrest arrival arrive arrogance arrogant arson
art ascend ascension ascent ascertain ashamed ashen ashes ashy aside askew
asleep asparagus aspect aspirate aspire aspirin astonish astound astride
astrology astronaut astronomy astute atlantic atlas atom atonable atop
atrium atrocious atrophy attach attain attempt attendant attendee attention
attentive attest attic attire attitude attractor attribute atypical auction
audacious audacity audible audibly audience audio audition augmented august
authentic author autism autistic autograph automaker automated automatic
autopilot available avalanche avatar avenge avenging avenue average aversion
avert aviation aviator avid avoid await awaken award aware awhile awkward
awning awoke awry axis babble babbling babied baboon backache backboard
backboned backdrop backed backer backfield backfire backhand backing
backlands backlash backless backlight backlit backlog backpack backpedal
backrest backroom backshift backside backslid backspace backspin backstab
backstage backtalk backtrack backup backward backwash backwater backyard
bacon bacteria bacterium badass badge badland badly badness baffle baffling
bagel bagful baggage bagged baggie bagginess bagging baggy bagpipe baguette
baked bakery bakeshop baking balance balancing balcony balmy balsamic bamboo
banana banish banister banjo bankable bankbook banked banker banking
banknote bankroll banner bannister banshee banter barbecue barbed barbell
barber barcode barge bargraph barista baritone barley barmaid barman barn
barometer barrack barracuda barrel barrette barricade barrier barstool
bartender barterer bash basically basics basil basin basis basket batboy
batch bath baton bats battalion battered battering battery batting battle
bauble bazooka blabber bladder blade blah blame blaming blanching blandness
blank blaspheme blasphemy blast blatancy blatantly blazer blazing bleach
bleak bleep blemish blend bless blighted blimp bling blinked blinker
blinking blinks blip blissful blitz blizzard bloated bloating blob blog
bloomers blooming blooper blot blouse blubber bluff bluish blunderer blunt
blurb blurred blurry blurt blush blustery boaster boastful boasting boat
bobbed bobbing bobble bobcat bobsled bobtail bodacious body bogged boggle
bogus boil bok bolster bolt bonanza bonded bonding bondless boned bonehead
boneless bonelike boney bonfire bonnet bonsai bonus bony boogeyman boogieman
book boondocks booted booth bootie booting bootlace bootleg boots boozy
borax boring borough borrower borrowing boss botanical botanist botany botch
both bottle bottling bottom bounce bouncing bouncy bounding boundless
bountiful bovine boxcar boxer boxing boxlike boxy breach breath breeches
breeching breeder breeding breeze breezy brethren brewery brewing briar
bribe brick bride bridged brigade bright brilliant brim bring brink brisket
briskly briskness bristle brittle broadband broadcast broaden broadly
broadness broadside broadways broiler broiling broken broker bronchial
bronco bronze bronzing brook broom brought browbeat brownnose browse
browsing bruising brunch brunette brunt brush brussels brute brutishly
bubble bubbling bubbly buccaneer bucked bucket buckle buckshot buckskin
bucktooth buckwheat buddhism buddhist budding buddy budget buffalo buffed
buffer buffing buffoon buggy bulb bulge bulginess bulgur bulk bulldog
bulldozer bullfight bullfrog bullhorn bullion bullish bullpen bullring
bullseye bullwhip bully bunch bundle bungee bunion bunkbed bunkhouse
bunkmate bunny bunt busboy bush busily busload bust busybody buzz cabana
cabbage cabbie cabdriver cable caboose cache cackle cacti cactus caddie
caddy cadet cadillac cadmium cage cahoots cake calamari calamity calcium
calculate calculus caliber calibrate calm caloric calorie calzone camcorder
cameo camera camisole camper campfire camping campsite campus canal canary
cancel candied candle candy cane canine canister cannabis canned canning
cannon cannot canola canon canopener canopy canteen canyon capable capably
capacity cape capillary capital capitol capped capricorn capsize capsule
caption captivate captive captivity capture caramel carat caravan carbon
cardboard carded cardiac cardigan cardinal cardstock carefully caregiver
careless caress caretaker cargo caring carless carload carmaker carnage
carnation carnival carnivore carol carpenter carpentry carpool carport
carried carrot carrousel carry cartel cartload carton cartoon cartridge
cartwheel carve carving carwash cascade case cash casing casino casket
cassette casually casualty catacomb catalog catalyst catalyze catapult
cataract catatonic catcall catchable catcher catching catchy caterer
catering catfight catfish cathedral cathouse catlike catnap catnip catsup
cattail cattishly cattle catty catwalk caucasian caucus causal causation
cause causing cauterize caution cautious cavalier cavalry caviar cavity
cedar celery celestial celibacy celibate celtic cement census ceramics
ceremony certainly certainty certified certify cesarean cesspool chafe
chaffing chain chair chalice challenge chamber chamomile champion chance
change channel chant chaos chaperone chaplain chapped chaps chapter
character charbroil charcoal charger charging chariot charity charm charred
charter charting chase chasing chaste chastise chastity chatroom chatter
chatting chatty cheating cheddar cheek cheer cheese cheesy chef chemicals
chemist chemo cherisher cherub chess chest chevron chevy chewable chewer
chewing chewy chief chihuahua childcare childhood childish childless
childlike chili chill chimp chip chirping chirpy chitchat chivalry chive
chloride chlorine choice chokehold choking chomp chooser choosing choosy
chop chosen chowder chowtime chrome chubby chuck chug chummy chump chunk
churn chute cider cilantro cinch cinema cinnamon circle circling circular
circulate circus citable citadel citation citizen citric citrus city civic
civil clad claim clambake clammy clamor clamp clamshell clang clanking
clapped clapper clapping clarify clarinet clarity clash clasp class clatter
clause clavicle claw clay clean clear cleat cleaver cleft clench clergyman
clerical clerk clever clicker client climate climatic cling clinic clinking
clip clique cloak clobber clock clone cloning closable closure clothes
clothing cloud clover clubbed clubbing clubhouse clump clumsily clumsy
clunky clustered clutch clutter coach coagulant coastal coaster coasting
coastland coastline coat coauthor cobalt cobbler cobweb cocoa coconut cod
coeditor coerce coexist coffee cofounder cognition cognitive cogwheel
coherence coherent cohesive coil coke cola cold coleslaw coliseum collage
collapse collar collected collector collide collie collision colonial
colonist colonize colony colossal colt coma come comfort comfy comic coming
comma commence commend comment commerce commode commodity commodore common
commotion commute commuting compacted compacter compactly compactor
companion company compare compel compile comply component composed composer
composite compost composure compound compress comprised computer computing
comrade concave conceal conceded concept concerned concert conch concierge
concise conclude concrete concur condense condiment condition condone
conducive conductor conduit cone confess confetti confidant confident
confider confiding configure confined confining confirm conflict conform
confound confront confused confusing confusion congenial congested congrats
congress conical conjoined conjure conjuror connected connector consensus
consent console consoling consonant constable constant constrain constrict
construct consult consumer consuming contact container contempt contend
contented contently contents contest context contort contour contrite
control contusion convene convent copartner cope copied copier copilot
coping copious copper copy coral cork cornball cornbread corncob cornea
corned corner cornfield cornflake cornhusk cornmeal cornstalk corny coronary
coroner corporal corporate corral correct corridor corrode corroding
corrosive corsage corset cortex cosigner cosmetics cosmic cosmos cosponsor
cost cottage cotton couch cough could countable countdown counting countless
country county courier covenant cover coveted coveting coyness cozily
coziness cozy crabbing crabgrass crablike crabmeat cradle cradling crafter
craftily craftsman craftwork crafty cramp cranberry crane cranial cranium
crank crate crave craving crawfish crawlers crawling crayfish crayon crazed
crazily craziness crazy creamed creamer creamlike crease creasing creatable
create creation creative creature credible credibly credit creed creme
creole crepe crept crescent crested cresting crestless crevice crewless
crewman crewmate crib cricket cried crier crimp crimson cringe cringing
crinkle crinkly crisped crisping crisply crispness crispy criteria critter
croak crock crook croon crop cross crouch crouton crowbar crowd crown
crucial crudely crudeness cruelly cruelness cruelty crumb crummiest crummy
crumpet crumpled cruncher crunching crunchy crusader crushable crushed
crusher crushing crust crux crying cryptic crystal cubbyhole cube cubical
cubicle cucumber cuddle cuddly cufflink culinary culminate culpable culprit
cultivate cultural culture cupbearer cupcake cupid cupped cupping curable
curator curdle cure curfew curing curled curler curliness curling curly
curry curse cursive cursor curtain curtly curtsy curvature curve curvy cushy
cusp cussed custard custodian custody customary customer customize customs
cut cycle cyclic cycling cyclist cylinder cymbal cytoplasm cytoplast dab dad
daffodil dagger daily daintily dainty dairy daisy dallying dance dancing
dandelion dander dandruff dandy danger dangle dangling daredevil dares
daringly darkened darkening darkish darkness darkroom darling darn dart
darwinism dash dastardly data datebook dating daughter daunting dawdler dawn
daybed daybreak daycare daydream daylight daylong dayroom daytime dazzler
dazzling deacon deafening deafness dealer dealing dealmaker dealt dean
debatable debate debating debit debrief debtless debtor debug debunk decade
decaf decal decathlon decay deceased deceit deceiver deceiving december
decency decent deception deceptive decibel decidable decimal decimeter
decipher deck declared decline decode decompose decorated decorator decoy
decrease decree dedicate dedicator deduce deduct deed deem deepen deeply
deepness deface defacing defame default defeat defection defective defendant
defender defense defensive deferral deferred defiance defiant defile
defiling define definite deflate deflation deflator deflected deflector
defog deforest defraud defrost deftly defuse defy degraded degrading
degrease degree dehydrate deity dejected delay delegate delegator delete
deletion delicacy delicate delicious delighted delirious delirium deliverer
delivery delouse delta deluge delusion deluxe demanding demeaning demeanor
demise democracy democrat demote demotion demystify denatured deniable
denial denim denote dense density dental dentist denture deny deodorant
deodorize departed departure depict deplete depletion deplored deploy deport
depose depraved depravity deprecate depress deprive depth deputize deputy
derail deranged derby derived desecrate deserve deserving designate designed
designer designing deskbound desktop deskwork desolate despair despise
despite destiny destitute destruct detached detail detection detective
detector detention detergent detest detonate detonator detoxify detract
deuce devalue deviancy deviant deviate deviation deviator device devious
devotedly devotee devotion devourer devouring devoutly dexterity dexterous
diabetes diabetic diabolic diagnoses diagnosis diagram dial diameter diaper
diaphragm diary dice dicing dictate dictation dictator difficult diffused
diffuser diffusion diffusive dig dilation diligence diligent dill dilute
dime diminish dimly dimmed dimmer dimness dimple diner dingbat dinghy
dinginess dingo dingy dining dinner diocese dioxide diploma dipped dipper
dipping directed direction directive directly directory direness dirtiness
disabled disagree disallow disarm disarray disaster disband disbelief
disburse discard discern discharge disclose discolor discount discourse
discover discuss disdain disengage disfigure disgrace dish disinfect disjoin
disk dislike disliking dislocate dislodge disloyal dismantle dismay dismiss
dismount disobey disorder disown disparate disparity dispatch dispense
dispersal dispersed disperser displace display displease disposal dispose
disprove dispute disregard disrupt dissuade distance distant distaste
distill distinct distort distract distress district distrust ditch ditto
ditzy dividable divided dividend dividers dividing divinely diving divinity
divisible divisibly division divisive divorcee dizziness dizzy doable docile
dock doctrine document dodge dodgy doily doing dole dollar dollhouse dollop
dolly dolphin domain domelike domestic dominion dominoes donated donation
donator donor donut doodle doorbell doorframe doorknob doorman doormat
doornail doorpost doorstep doorstop doorway doozy dork dormitory dorsal
dosage dose dotted doubling douche dove down dowry doze drab dragging
dragonfly dragonish dragster drainable drainage drained drainer drainpipe
dramatic dramatize drank drapery drastic draw dreaded dreadful dreadlock
dreamboat dreamily dreamland dreamless dreamlike dreamt dreamy drearily
dreary drench dress drew dribble dried drier drift driller drilling
drinkable drinking dripping drippy drivable driven driver driveway driving
drizzle drizzly drone drool droop dropbox dropkick droplet dropout dropper
drove drown drowsily drudge drum dry dubbed dubiously duchess duckbill
ducking duckling ducktail ducky duct dude duffel dugout duh duke duller
dullness duly dumping dumpling dumpster duo dupe duplex duplicate duplicity
durable durably duration duress during dusk dust dutiful duty duvet dwarf
dweeb dwelled dweller dwelling dwindle dwindling dynamic dynamite dynasty
dyslexia dyslexic each eagle earache eardrum earflap earful earlobe early
earmark earmuff earphone earpiece earplugs earring earshot earthen earthlike
earthling earthly earthworm earthy earwig easeful easel easiest easily
easiness easing eastbound eastcoast easter eastward eatable eaten eatery
eating eats ebay ebony ebook ecard eccentric echo eclair eclipse ecologist
ecology economic economist economy ecosphere ecosystem edge edginess edging
edgy edition editor educated education educator eel effective effects
efficient effort eggbeater egging eggnog eggplant eggshell egomaniac egotism
egotistic either eject elaborate elastic elated elbow eldercare elderly
eldest electable election elective elephant elevate elevating elevation
elevator eleven elf eligible eligibly eliminate elite elitism elixir elk
ellipse elliptic elm elongated elope eloquence eloquent elsewhere elude
elusive elves email embargo embark embassy embattled embellish ember
embezzle emblaze emblem embody embolism emboss embroider emcee emerald
emergency emission emit emote emoticon emotion empathic empathy emperor
emphases emphasis emphasize emphatic empirical employed employee employer
emporium empower emptier emptiness empty emu enable enactment enamel
enchanted enchilada encircle enclose enclosure encode encore encounter
encourage encroach encrust encrypt endanger endeared endearing ended ending
endless endnote endocrine endorphin endorse endowment endpoint endurable
endurance enduring energetic energize energy enforced enforcer engaged
engaging engine engorge engraved engraver engraving engross engulf enhance
enigmatic enjoyable enjoyably enjoyer enjoying enjoyment enlarged enlarging
enlighten enlisted enquirer enrage enrich enroll enslave ensnare ensure
entail entangled entering entertain enticing entire entitle entity entomb
entourage entrap entree entrench entrust entryway entwine enunciate envelope
enviable enviably envious envision envoy envy enzyme epic epidemic epidermal
epidermis epidural epilepsy epileptic epilogue epiphany episode equal equate
equation equator equinox equipment equity equivocal eradicate erasable
erased eraser erasure ergonomic errand errant erratic error erupt escalate
escalator escapable escapade escapist escargot eskimo esophagus espionage
espresso esquire essay essence essential establish estate esteemed estimate
estimator estranged estrogen etching eternal eternity ethanol ether
ethically ethics euphemism evacuate evacuee evade evaluate evaluator
evaporate evasion evasive even everglade evergreen everybody everyday
everyone evict evidence evident evil evoke evolution evolve exact exalted
example excavate excavator exceeding exception excess exchange excitable
exciting exclaim exclude excluding exclusion exclusive excretion excretory
excursion excusable excusably excuse exemplary exemplify exemption exerciser
exert exes exfoliate exhale exhaust exhume exile existing exit exodus
exonerate exorcism exorcist expand expanse expansion expansive expectant
expedited expediter expel expend expenses expensive expert expire expiring
explain expletive explicit explode exploit explore exploring exponent
exporter exposable expose exposure express expulsion exquisite extended
extending extent extenuate exterior external extinct extortion extradite
extras extrovert extrude extruding exuberant fable fabric fabulous facebook
facecloth facedown faceless facelift faceplate faceted facial facility
facing facsimile faction factoid factor factsheet factual faculty fade
fading failing falcon fall false falsify fame familiar family famine
famished fanatic fancied fanciness fancy fanfare fang fanning fantasize
fantastic fantasy fascism fastball faster fasting fastness faucet favorable
favorably favored favoring favorite fax feast federal fedora feeble feed
feel feisty feline feminine feminism feminist feminize femur fence fencing
fender ferment fernlike ferocious ferocity ferret ferris ferry fervor fester
festival festive festivity fetal fetch fever fiber fiction fiddle fiddling
fidelity fidgeting fidgety fifteen fifth fiftieth fifty figment figure
figurine filing filled filler filling film filter filth filtrate finale
finalist finalize finally finance financial finch fineness finer finicky
finished finisher finishing finite finless finlike fiscally fit five flaccid
flagman flagpole flagship flagstick flagstone flail flakily flaky flame
flammable flanked flanking flannels flap flaring flashback flashbulb
flashcard flashily flashing flashy flask flatbed flatfoot flatly flatness
flatten flattered flatterer flattery flattop flatware flatworm flavored
flavorful flavoring flaxseed fled fleshed fleshy flick flier flight flinch
fling flint flip flirt float flock flogging flop floral florist floss
flounder flyable flyaway flyer flying flyover flypaper foam foe fog foil
folic folk follicle follow fondling fondly fondness fondue font food fool
footage football footbath footboard footer footgear foothill foothold
footing footless footman footnote footpad footpath footprint footrest
footsie footsore footwear footwork fossil foster founder founding fountain
fox foyer fraction fracture fragile fragility fragment fragrance fragrant
frail frame framing frantic fraternal frayed fraying frays freckled freckles
freebase freebee freebie freedom freefall freehand freeing freeload freely
freemason freeness freestyle freeware freeway freewill freezable freezing
freight french frenzied frenzy frequency frequent fresh fretful fretted
friction friday fridge fried friend frighten frightful frigidity frigidly
frill fringe frisbee frisk fritter frivolous frolic from front frostbite
frosted frostily frosting frostlike frosty froth frown frozen fructose
frugality frugally fruit frustrate frying gab gaffe gag gainfully gaining
gains gala gallantly galleria gallery galley gallon gallows gallstone galore
galvanize gambling game gaming gamma gander gangly gangrene gangway gap
garage garbage garden gargle garland garlic garment garnet garnish garter
gas gatherer gathering gating gauging gauntlet gauze gave gawk gazing gear
gecko geek geiger gem gender generic generous genetics genre gentile
gentleman gently gents geography geologic geologist geology geometric
geometry geranium gerbil geriatric germicide germinate germless germproof
gestate gestation gesture getaway getting getup giant gibberish giblet
giddily giddiness giddy gift gigabyte gigahertz gigantic giggle giggling
giggly gigolo gilled gills gimmick girdle giveaway given giver giving gizmo
gizzard glacial glacier glade gladiator gladly glamorous glamour glance
glancing glandular glare glaring glass glaucoma glazing gleaming gleeful
glider gliding glimmer glimpse glisten glitch glitter glitzy gloater
gloating gloomily gloomy glorified glorifier glorify glorious glory gloss
glove glowing glowworm glucose glue gluten glutinous glutton gnarly gnat
goal goatskin goes goggles going goldfish goldmine goldsmith golf goliath
gonad gondola gone gong good gooey goofball goofiness goofy google goon
gopher gore gorged gorgeous gory gosling gossip gothic gotten gout gown grab
graceful graceless gracious gradation graded grader gradient grading
gradually graduate graffiti grafted grafting grain granddad grandkid grandly
grandma grandpa grandson granite granny granola grant granular grape graph
grapple grappling grasp grass gratified gratify grating gratitude gratuity
gravel graveness graves graveyard gravitate gravity gravy gray grazing
greasily greedily greedless greedy green greeter greeting grew greyhound
grid grief grievance grieving grievous grill grimace grimacing grime
griminess grimy grinch grinning grip gristle grit groggily groggy groin
groom groove grooving groovy grope ground grouped grout grove grower growing
growl grub grudge grudging grueling gruffly grumble grumbling grumbly
grumpily grunge grunt guacamole guidable guidance guide guiding guileless
guise gulf gullible gully gulp gumball gumdrop gumminess gumming gummy
gurgle gurgling guru gush gusto gusty gutless guts gutter guy guzzler
gyration habitable habitant habitat habitual hacked hacker hacking hacksaw
had haggler haiku half halogen halt halved halves hamburger hamlet hammock
hamper hamster hamstring handbag handball handbook handbrake handcart
handclap handclasp handcraft handcuff handed handful handgrip handgun
handheld handiness handiwork handlebar handled handler handling handmade
handoff handpick handprint handrail handsaw handset handsfree handshake
handstand handwash handwork handwoven handwrite handyman hangnail hangout
hangover hangup hankering hankie hanky haphazard happening happier happiest
happily happiness happy harbor hardcopy hardcore hardcover harddisk hardened
hardener hardening hardhat hardhead hardiness hardly hardness hardship
hardware hardwired hardwood hardy harmful harmless harmonica harmonics
harmonize harmony harness harpist harsh harvest hash hassle haste hastily
hastiness hasty hatbox hatchback hatchery hatchet hatching hatchling hate
hatless hatred haunt haven hazard hazelnut hazily haziness hazing hazy
headache headband headboard headcount headdress headed header headfirst
headgear heading headlamp headless headlock headphone headpiece headrest
headroom headscarf headset headsman headstand headstone headway headwear
heap heat heave heavily heaviness heaving hedge hedging heftiness hefty
helium helmet helper helpful helping helpless helpline hemlock hemstitch
hence henchman henna herald herbal herbicide herbs heritage hermit heroics
heroism herring herself hertz hesitancy hesitant hesitate hexagon hexagram
hubcap huddle huddling huff hug hula hulk hull human humble humbling humbly
humid humiliate humility humming hummus humongous humorist humorless
humorous humpback humped humvee hunchback hundredth hunger hungrily hungry
hunk hunter hunting huntress huntsman hurdle hurled hurler hurling hurray
hurricane hurried hurry hurt husband hush husked huskiness hut hybrid
hydrant hydrated hydration hydrogen hydroxide hyperlink hypertext hyphen
hypnoses hypnosis hypnotic hypnotism hypnotist hypnotize hypocrisy hypocrite
ibuprofen ice iciness icing icky icon icy idealism idealist idealize ideally
idealness identical identify identity ideology idiocy idiom idly igloo
ignition ignore iguana illicitly illusion illusive image imaginary imagines
imaging imbecile imitate imitation immature immerse immersion imminent
immobile immodest immorally immortal immovable immovably immunity immunize
impaired impale impart impatient impeach impeding impending imperfect
imperial impish implant implement implicate implicit implode implosion
implosive imply impolite important importer impose imposing impotence
impotency impotent impound imprecise imprint imprison impromptu improper
improve improving improvise imprudent impulse impulsive impure impurity
iodine iodize ion ipad iphone ipod irate irk iron irregular irrigate
irritable irritably irritant irritate islamic islamist isolated isolating
isolation isotope issue issuing italicize italics item itinerary itunes
ivory ivy jab jackal jacket jackknife jackpot jailbird jailbreak jailer
jailhouse jalapeno jam janitor january jargon jarring jasmine jaundice jaunt
java jawed jawless jawline jaws jaybird jaywalker jazz jeep jeeringly
jellied jelly jersey jester jet jiffy jigsaw jimmy jingle jingling jinx
jitters jittery job jockey jockstrap jogger jogging john joining jokester
jokingly jolliness jolly jolt jot jovial joyfully joylessly joyous joyride
joystick jubilance jubilant judge judgingly judicial judiciary judo juggle
juggling jugular juice juiciness juicy jujitsu jukebox july jumble jumbo
jump junction juncture june junior juniper junkie junkman junkyard jurist
juror jury justice justifier justify justly justness juvenile kabob kangaroo
karaoke karate karma kebab keenly keenness keep keg kelp kennel kept
kerchief kerosene kettle kick kiln kilobyte kilogram kilometer kilowatt kilt
kimono kindle kindling kindly kindness kindred kinetic kinfolk king kinship
kinsman kinswoman kissable kisser kissing kitchen kite kitten kitty kiwi
kleenex knapsack knee knelt knickers knoll koala kooky kosher krypton kudos
kung labored laborer laboring laborious labrador ladder ladies ladle ladybug
ladylike lagged lagging lagoon lair lake lance landed landfall landfill
landing landlady landless landline landlord landmark landmass landmine
landowner landscape landside landslide language lankiness lanky lantern
lapdog lapel lapped lapping laptop lard large lark lash lasso last latch
late lather latitude latrine latter latticed launch launder laundry laurel
lavender lavish laxative lazily laziness lazy lecturer left legacy legal
legend legged leggings legible legibly legislate lego legroom legume
legwarmer legwork lemon lend length lens lent leotard lesser letdown
lethargic lethargy letter lettuce level leverage levers levitate levitator
liability liable liberty librarian library licking licorice lid life lifter
lifting liftoff ligament likely likeness likewise liking lilac lilly lily
limb limeade limelight limes limit limping limpness line lingo linguini
linguist lining linked linoleum linseed lint lion lip liquefy liqueur liquid
lisp list litigate litigator litmus litter little livable lived lively liver
livestock lividly living lizard lubricant lubricate lucid luckily luckiness
luckless lucrative ludicrous lugged lukewarm lullaby lumber luminance
luminous lumpiness lumping lumpish lunacy lunar lunchbox luncheon lunchroom
lunchtime lung lurch lure luridness lurk lushly lushness luster lustfully
lustily lustiness lustrous lusty luxurious luxury lying lyrically lyricism
lyricist lyrics macarena macaroni macaw mace machine machinist magazine
magenta maggot magical magician magma magnesium magnetic magnetism magnetize
magnifier magnify magnitude magnolia mahogany maimed majestic majesty
majorette majority makeover maker makeshift making malformed malt mama
mammal mammary mammogram manager managing manatee mandarin mandate mandatory
mandolin manger mangle mango mangy manhandle manhole manhood manhunt
manicotti manicure manifesto manila mankind manlike manliness manly manmade
manned mannish manor manpower mantis mantra manual many map marathon
marauding marbled marbles marbling march mardi margarine margarita margin
marigold marina marine marital maritime marlin marmalade maroon married
marrow marry marshland marshy marsupial marvelous marxism mascot masculine
mashed mashing massager masses massive mastiff matador matchbook matchbox
matcher matching matchless material maternal maternity math mating matriarch
matrimony matrix matron matted matter maturely maturing maturity mauve
maverick maximize maximum maybe mayday mayflower moaner moaning mobile
mobility mobilize mobster mocha mocker mockup modified modify modular
modulator module moisten moistness moisture molar molasses mold molecular
molecule molehill mollusk mom monastery monday monetary monetize moneybags
moneyless moneywise mongoose mongrel monitor monkhood monogamy monogram
monologue monopoly monorail monotone monotype monoxide monsieur monsoon
monstrous monthly monument moocher moodiness moody mooing moonbeam mooned
moonlight moonlike moonlit moonrise moonscape moonshine moonstone moonwalk
mop morale morality morally morbidity morbidly morphine morphing morse
mortality mortally mortician mortified mortify mortuary mosaic mossy most
mothball mothproof motion motivate motivator motive motocross motor motto
mountable mountain mounted mounting mourner mournful mouse mousiness
moustache mousy mouth movable move movie moving mower mowing much muck mud
mug mulberry mulch mule mulled mullets multiple multiply multitask multitude
mumble mumbling mumbo mummified mummify mummy mumps munchkin mundane
municipal muppet mural murkiness murky murmuring muscular museum mushily
mushiness mushroom mushy music musket muskiness musky mustang mustard muster
mustiness musty mutable mutate mutation mute mutilated mutilator mutiny mutt
mutual muzzle myself myspace mystified mystify myth nacho nag nail name
naming nanny nanometer nape napkin napped napping nappy narrow nastily
nastiness national native nativity natural nature naturist nautical navigate
navigator navy nearby nearest nearly nearness neatly neatness nebula
nebulizer nectar negate negation negative neglector negligee negligent
negotiate nemeses nemesis neon nephew nerd nervous nervy nest net neurology
neuron neurosis neurotic neuter neutron never next nibble nickname nicotine
niece nifty nimble nimbly nineteen ninetieth ninja nintendo ninth nuclear
nuclei nucleus nugget nullify number numbing numbly numbness numeral
numerate numerator numeric numerous nuptials nursery nursing nurture nutcase
nutlike nutmeg nutrient nutshell nuttiness nutty nuzzle nylon oaf oak oasis
oat obedience obedient obituary object obligate obliged oblivion oblivious
oblong obnoxious oboe obscure obscurity observant observer observing
obsessed obsession obsessive obsolete obstacle obstinate obstruct obtain
obtrusive obtuse obvious occultist occupancy occupant occupier occupy ocean
ocelot octagon octane october octopus ogle oil oink ointment okay old olive
olympics omega omen ominous omission omit omnivore onboard oncoming ongoing
onion online onlooker only onscreen onset onshore onslaught onstage onto
onward onyx oops ooze oozy opacity opal open operable operate operating
operation operative operator opium opossum opponent oppose opposing opposite
oppressed oppressor opt opulently osmosis other otter ouch ought ounce
outage outback outbid outboard outbound outbreak outburst outcast outclass
outcome outdated outdoors outer outfield outfit outflank outgoing outgrow
outhouse outing outlast outlet outline outlook outlying outmatch outmost
outnumber outplayed outpost outpour output outrage outrank outreach outright
outscore outsell outshine outshoot outsider outskirts outsmart outsource
outspoken outtakes outthink outward outweigh outwit oval ovary oven overact
overall overarch overbid overbill overbite overblown overboard overbook
overbuilt overcast overcoat overcome overcook overcrowd overdraft overdrawn
overdress overdrive overdue overeager overeater overexert overfed overfeed
overfill overflow overfull overgrown overhand overhang overhaul overhead
overhear overheat overhung overjoyed overkill overlabor overlaid overlap
overlay overload overlook overlord overlying overnight overpass overpay
overplant overplay overpower overprice overrate overreach overreact override
overripe overrule overrun overshoot overshot oversight oversized oversleep
oversold overspend overstate overstay overstep overstock overstuff oversweet
overtake overthrow overtime overtly overtone overture overturn overuse
overvalue overview overwrite owl oxford oxidant oxidation oxidize oxidizing
oxygen oxymoron oyster ozone paced pacemaker pacific pacifier pacifism
pacifist pacify padded padding paddle paddling padlock pagan pager paging
pajamas palace palatable palm palpable palpitate paltry pampered pamperer
pampers pamphlet panama pancake pancreas panda pandemic pang panhandle panic
panning panorama panoramic panther pantomime pantry pants pantyhose
paparazzi papaya paper paprika papyrus parabola parachute parade paradox
paragraph parakeet paralegal paralyses paralysis paralyze paramedic
parameter paramount parasail parasite parasitic parcel parched parchment
pardon parish parka parking parkway parlor parmesan parole parrot parsley
parsnip partake parted parting partition partly partner partridge party
passable passably passage passcode passenger passerby passing passion
passive passivism passover passport password pasta pasted pastel pastime
pastor pastrami pasture pasty patchwork patchy paternal paternity path
patience patient patio patriarch patriot patrol patronage patronize pauper
pavement paver pavestone pavilion paving pawing payable payback paycheck
payday payee payer paying payment payphone payroll pebble pebbly pecan
pectin peculiar peddling pediatric pedicure pedigree pedometer pegboard
pelican pellet pelt pelvis penalize penalty pencil pendant pending penholder
penknife pennant penniless penny penpal pension pentagon pentagram pep
perceive percent perch percolate perennial perfected perfectly perfume
periscope perish perjurer perjury perkiness perky perm peroxide perpetual
perplexed persecute persevere persuaded persuader pesky peso pessimism
pessimist pester pesticide petal petite petition petri petroleum petted
petticoat pettiness petty petunia phantom phobia phoenix phonebook phoney
phonics phoniness phony phosphate photo phrase phrasing placard placate
placidly plank planner plant plasma plaster plastic plated platform plating
platinum platonic platter platypus plausible plausibly playable playback
player playful playgroup playhouse playing playlist playmaker playmate
playoff playpen playroom playset plaything playtime plaza pleading pleat
pledge plentiful plenty plethora plexiglas pliable plod plop plot plow ploy
pluck plug plunder plunging plural plus plutonium plywood poach pod poem
poet pogo pointed pointer pointing pointless pointy poise poison poker
poking polar police policy polio polish politely polka polo polyester
polygon polygraph polymer poncho pond pony popcorn pope poplar popper poppy
popsicle populace popular populate porcupine pork porous porridge portable
portal portfolio porthole portion portly portside poser posh posing possible
possibly possum postage postal postbox postcard posted poster posting
postnasal posture postwar pouch pounce pouncing pound pouring pout powdered
powdering powdery power powwow pox praising prance prancing pranker prankish
prankster prayer praying preacher preaching preachy preamble precinct
precise precision precook precut predator predefine predict preface prefix
preflight preformed pregame pregnancy pregnant preheated prelaunch prelaw
prelude premiere premises premium prenatal preoccupy preorder prepaid prepay
preplan preppy preschool prescribe preseason preset preshow president
presoak press presume presuming preteen pretended pretender pretense pretext
pretty pretzel prevail prevalent prevent preview previous prewar prewashed
prideful pried primal primarily primary primate primer primp princess print
prior prism prison prissy pristine privacy private privatize prize proactive
probable probably probation probe probing probiotic problem procedure
process proclaim procreate procurer prodigal prodigy produce product profane
profanity professed professor profile profound profusely progeny prognosis
program progress projector prologue prolonged promenade prominent promoter
promotion prompter promptly prone prong pronounce pronto proofing proofread
proofs propeller properly property proponent proposal propose props prorate
protector protegee proton prototype protozoan protract protrude proud
provable proved proven provided provider providing province proving provoke
provoking provolone prowess prowler prowling proximity proxy prozac prude
prudishly prune pruning pry psychic public publisher pucker pueblo pug pull
pulmonary pulp pulsate pulse pulverize puma pumice pummel punch punctual
punctuate punctured pungent punisher punk pupil puppet puppy purchase
pureblood purebred purely pureness purgatory purge purging purifier purify
purist puritan purity purple purplish purposely purr purse pursuable
pursuant pursuit purveyor pushcart pushchair pusher pushiness pushing
pushover pushpin pushup pushy putdown putt puzzle puzzling pyramid pyromania
python quack quadrant quail quaintly quake quaking qualified qualifier
qualify quality qualm quantum quarrel quarry quartered quarterly quarters
quartet quench query quicken quickly quickness quicksand quickstep quiet
quill quilt quintet quintuple quirk quit quiver quizzical quotable quotation
quote rabid race racing racism rack racoon radar radial radiance radiantly
radiated radiation radiator radio radish raffle raft rage ragged raging
ragweed raider railcar railing railroad railway raisin rake raking rally
ramble rambling ramp ramrod ranch rancidity random ranged ranger ranging
ranked ranking ransack ranting rants rare rarity rascal rash rasping ravage
raven ravine raving ravioli ravishing reabsorb reach reacquire reaction
reactive reactor reaffirm ream reanalyze reappear reapply reappoint
reapprove rearrange rearview reason reassign reassure reattach reawake
rebalance rebate rebel rebirth reboot reborn rebound rebuff rebuild rebuilt
reburial rebuttal recall recant recapture recast recede recent recess
recharger recipient recital recite reckless reclaim recliner reclining
recluse reclusive recognize recoil recollect recolor reconcile reconfirm
reconvene recopy record recount recoup recovery recreate rectal rectangle
rectified rectify recycled recycler recycling reemerge reenact reenter
reentry reexamine referable referee reference refill refinance refined
refinery refining refinish reflected reflector reflex reflux refocus refold
reforest reformat reformed reformer reformist refract refrain refreeze
refresh refried refueling refund refurbish refurnish refusal refuse refusing
refutable refute regain regalia regally reggae regime region register
registrar registry regress regretful regroup regular regulate regulator
rehab reheat rehire rehydrate reimburse reissue reiterate rejoice rejoicing
rejoin rekindle relapse relapsing relatable related relation relative relax
relay relearn release relenting reliable reliably reliance reliant relic
relieve relieving relight relish relive reload relocate relock reluctant
rely remake remark remarry rematch remedial remedy remember reminder
remindful remission remix remnant remodeler remold remorse remote removable
removal removed remover removing rename renderer rendering rendition
renegade renewable renewably renewal renewed renounce renovate renovator
rentable rental rented renter reoccupy reoccur reopen reorder repackage
repacking repaint repair repave repaying repayment repeal repeated repeater
repent rephrase replace replay replica reply reporter repose repossess
repost repressed reprimand reprint reprise reproach reprocess reproduce
reprogram reps reptile reptilian repugnant repulsion repulsive repurpose
reputable reputably request require requisite reroute rerun resale resample
rescuer reseal research reselect reseller resemble resend resent reset
reshape reshoot reshuffle residence residency resident residual residue
resigned resilient resistant resisting resize resolute resolved resonant
resonate resort resource respect resubmit result resume resupply resurface
resurrect retail retainer retaining retake retaliate retention rethink
retinal retired retiree retiring retold retool retorted retouch retrace
retract retrain retread retreat retrial retrieval retriever retry return
retying retype reunion reunite reusable reuse reveal reveler revenge revenue
reverb revered reverence reverend reversal reverse reversing reversion
revert revisable revise revision revisit revivable revival reviver reviving
revocable revoke revolt revolver revolving reward rewash rewind rewire
reword rework rewrap rewrite rhyme ribbon ribcage rice riches richly
richness rickety ricotta riddance ridden ride riding rifling rift rigging
rigid rigor rimless rimmed rind rink rinse rinsing riot ripcord ripeness
ripening ripping ripple rippling riptide rise rising risk risotto ritalin
ritzy rival riverbank riverbed riverboat riverside riveter riveting roamer
roaming roast robbing robe robin robotics robust rockband rocker rocket
rockfish rockiness rocking rocklike rockslide rockstar rocky rogue roman
romp rope roping roster rosy rotten rotting rotunda roulette rounding
roundish roundness roundup roundworm routine routing rover roving royal
rubbed rubber rubbing rubble rubdown ruby ruckus rudder rug ruined rule
rumble rumbling rummage rumor runaround rundown runner running runny runt
runway rupture rural ruse rush rust rut sabbath sabotage sacrament sacred
sacrifice sadden saddlebag saddled saddling sadly sadness safari safeguard
safehouse safely safeness saffron saga sage sagging saggy said saint sake
salad salami salaried salary saline salon saloon salsa salt salutary salute
salvage salvaging salvation same sample sampling sanction sanctity sanctuary
sandal sandbag sandbank sandbar sandblast sandbox sanded sandfish sanding
sandlot sandpaper sandpit sandstone sandstorm sandworm sandy sanitary
sanitizer sank santa sapling sappiness sappy sarcasm sarcastic sardine sash
sasquatch sassy satchel satiable satin satirical satisfied satisfy saturate
saturday sauciness saucy sauna savage savanna saved savings savior savor
saxophone say scabbed scabby scalded scalding scale scaling scallion scallop
scalping scam scandal scanner scanning scant scapegoat scarce scarcity
scarecrow scared scarf scarily scariness scarring scary scavenger scenic
schedule schematic scheme scheming schilling schnapps scholar science
scientist scion scoff scolding scone scoop scooter scope scorch scorebook
scorecard scored scoreless scorer scoring scorn scorpion scotch scoundrel
scoured scouring scouting scouts scowling scrabble scraggly scrambled
scrambler scrap scratch scrawny screen scribble scribe scribing scrimmage
script scroll scrooge scrounger scrubbed scrubber scruffy scrunch scrutiny
scuba scuff sculptor sculpture scurvy scuttle secluded secluding seclusion
second secrecy secret sectional sector secular securely security sedan
sedate sedation sedative sediment seduce seducing segment seismic seizing
seldom selected selection selective selector self seltzer semantic semester
semicolon semifinal seminar semisoft semisweet senate senator send senior
senorita sensation sensitive sensitize sensually sensuous sepia september
septic septum sequel sequence sequester series sermon serotonin serpent
serrated serve service serving sesame sessions setback setting settle
settling setup sevenfold seventeen seventh seventy severity shabby shack
shaded shadily shadiness shading shadow shady shaft shakable shakily
shakiness shaking shaky shale shallot shallow shame shampoo shamrock shank
shanty shape shaping share sharpener sharper sharpie sharply sharpness shawl
sheath shed sheep sheet shelf shell shelter shelve shelving sherry shield
shifter shifting shiftless shifty shimmer shimmy shindig shine shingle
shininess shining shiny ship shirt shivering shock shone shoplift shopper
shopping shoptalk shore shortage shortcake shortcut shorten shorter
shorthand shortlist shortly shortness shorts shortwave shorty shout shove
showbiz showcase showdown shower showgirl showing showman shown showoff
showpiece showplace showroom showy shrank shrapnel shredder shredding
shrewdly shriek shrill shrimp shrine shrink shrivel shrouded shrubbery
shrubs shrug shrunk shucking shudder shuffle shuffling shun shush shut shy
siamese siberian sibling siding sierra siesta sift sighing silenced silencer
silent silica silicon silk silliness silly silo silt silver similarly simile
simmering simple simplify simply sincere sincerity singer singing single
singular sinister sinless sinner sinuous sip siren sister sitcom sitter
sitting situated situation sixfold sixteen sixth sixties sixtieth sixtyfold
sizable sizably size sizing sizzle sizzling skater skating skedaddle
skeletal skeleton skeptic sketch skewed skewer skid skied skier skies skiing
skilled skillet skillful skimmed skimmer skimming skimpily skincare skinhead
skinless skinning skinny skintight skipper skipping skirmish skirt skittle
skydiver skylight skyline skype skyrocket skyward slab slacked slacker
slacking slackness slacks slain slam slander slang slapping slapstick
slashed slashing slate slather slaw sled sleek sleep sleet sleeve slept
sliceable sliced slicer slicing slick slider slideshow sliding slighted
slighting slightly slimness slimy slinging slingshot slinky slip slit sliver
slobbery slogan sloped sloping sloppily sloppy slot slouching slouchy sludge
slug slum slurp slush sly small smartly smartness smasher smashing smashup
smell smelting smile smilingly smirk smite smith smitten smock smog smoked
smokeless smokiness smoking smoky smolder smooth smother smudge smudgy
smuggler smuggling smugly smugness snack snagged snaking snap snare snarl
snazzy sneak sneer sneeze sneezing snide sniff snippet snipping snitch
snooper snooze snore snoring snorkel snort snout snowbird snowboard
snowbound snowcap snowdrift snowdrop snowfall snowfield snowflake snowiness
snowless snowman snowplow snowshoe snowstorm snowsuit snowy snub snuff
snuggle snugly snugness speak spearfish spearhead spearman spearmint species
specimen specked speckled specks spectacle spectator spectrum speculate
speech speed spellbind speller spelling spendable spender spending spent
spew sphere spherical sphinx spider spied spiffy spill spilt spinach spinal
spindle spinner spinning spinout spinster spiny spiral spirited spiritism
spirits spiritual splashed splashing splashy splatter spleen splendid
splendor splice splicing splinter splotchy splurge spoilage spoiled spoiler
spoiling spoils spoken spokesman sponge spongy sponsor spoof spookily spooky
spool spoon spore sporting sports sporty spotless spotlight spotted spotter
spotting spotty spousal spouse spout sprain sprang sprawl spray spree sprig
spring sprinkled sprinkler sprint sprite sprout spruce sprung spry spud spur
sputter spyglass squabble squad squall squander squash squatted squatter
squatting squeak squealer squealing squeamish squeegee squeeze squeezing
squid squiggle squiggly squint squire squirt squishier squishy stability
stabilize stable stack stadium staff stage staging stagnant stagnate
stainable stained staining stainless stalemate staleness stalling stallion
stamina stammer stamp stand stank staple stapling starboard starch stardom
stardust starfish stargazer staring stark starless starlet starlight starlit
starring starry starship starter starting startle startling startup starved
starving stash state static statistic statue stature status statute
statutory staunch stays steadfast steadier steadily steadying steam steed
steep steerable steering steersman stegosaur stellar stem stench stencil
step stereo sterile sterility sterilize sterling sternness sternum stew
stick stiffen stiffly stiffness stifle stifling stillness stilt stimulant
stimulate stimuli stimulus stinger stingily stinging stingray stingy
stinking stinky stipend stipulate stir stitch stock stoic stoke stole stomp
stonewall stoneware stonework stoning stony stood stooge stool stoop
stoplight stoppable stoppage stopped stopper stopping stopwatch storable
storage storeroom storewide storm stout stove stowaway stowing straddle
straggler strained strainer straining strangely stranger strangle strategic
strategy stratus straw stray streak stream street strength strenuous strep
stress stretch strewn stricken strict stride strife strike striking strive
striving strobe strode stroller strongbox strongly strongman struck
structure strudel struggle strum strung strut stubbed stubble stubbly
stubborn stucco stuck student studied studio study stuffed stuffing stuffy
stumble stumbling stump stung stunned stunner stunning stunt stupor sturdily
sturdy styling stylishly stylist stylized stylus suave subarctic subatomic
subdivide subdued subduing subfloor subgroup subheader subject sublease
sublet sublevel sublime submarine submerge submersed submitter subpanel
subpar subplot subprime subscribe subscript subsector subside subsiding
subsidize subsidy subsoil subsonic substance subsystem subtext subtitle
subtly subtotal subtract subtype suburb subway subwoofer subzero succulent
such suction sudden sudoku suds sufferer suffering suffice suffix suffocate
suffrage sugar suggest suing suitable suitably suitcase suitor sulfate
sulfide sulfite sulfur sulk sullen sulphate sulphuric sultry superbowl
superglue superhero superior superjet superman supermom supernova supervise
supper supplier supply support supremacy supreme surcharge surely sureness
surface surfacing surfboard surfer surgery surgical surging surname surpass
surplus surprise surreal surrender surrogate surround survey survival
survive surviving survivor sushi suspect suspend suspense sustained
sustainer swab swaddling swagger swampland swan swapping swarm sway swear
sweat sweep swell swept swerve swifter swiftly swiftness swimmable swimmer
swimming swimsuit swimwear swinger swinging swipe swirl switch swivel
swizzle swooned swoop swoosh swore sworn swung sycamore sympathy symphonic
symphony symptom synapse syndrome synergy synopses synopsis synthesis
synthetic syrup system tabasco tabby tableful tables tablet tableware
tabloid tackiness tacking tackle tackling tacky taco tactful tactical
tactics tactile tactless tadpole taekwondo tag tainted take taking talcum
talisman tall talon tamale tameness tamer tamper tank tanned tannery tanning
tantrum tapeless tapered tapering tapestry tapioca tapping taps tarantula
target tarmac tarnish tarot tartar tartly tartness task tassel taste
tastiness tasting tasty tattered tattle tattling tattoo taunt tavern thank
that thaw theater theatrics thee theft theme theology theorize thermal
thermos thesaurus these thesis thespian thicken thicket thickness thieving
thievish thigh thimble thing think thinly thinner thinness thinning
thirstily thirsting thirsty thirteen thirty thong thorn those thousand
thrash thread threaten threefold thrift thrill thrive thriving throat
throbbing throng throttle throwaway throwback thrower throwing thud thumb
thumping thursday thus thwarting thyself tiara tibia tidal tidbit tidiness
tidings tidy tiger tighten tightly tightness tightrope tightwad tigress tile
tiling till tilt timid timing timothy tinderbox tinfoil tingle tingling
tingly tinker tinkling tinsel tinsmith tint tinwork tiny tipoff tipped
tipper tipping tiptoeing tiptop tiring tissue trace tracing track traction
tractor trade trading tradition traffic tragedy trailing trailside train
traitor trance tranquil transfer transform translate transpire transport
transpose trapdoor trapeze trapezoid trapped trapper trapping traps trash
travel traverse travesty tray treachery treading treadmill treason treat
treble tree trekker tremble trembling tremor trench trend trespass triage
trial triangle tribesman tribunal tribune tributary tribute triceps trickery
trickily tricking trickle trickster tricky tricolor tricycle trident tried
trifle trifocals trillion trilogy trimester trimmer trimming trimness
trinity trio tripod tripping triumph trivial trodden trolling trombone
trophy tropical tropics trouble troubling trough trousers trout trowel truce
truck truffle trump trunks trustable trustee trustful trusting trustless
truth try tubby tubeless tubular tucking tuesday tug tuition tulip tumble
tumbling tummy turban turbine turbofan turbojet turbulent turf turkey
turmoil turret turtle tusk tutor tutu tux tweak tweed tweet tweezers twelve
twentieth twenty twerp twice twiddle twiddling twig twilight twine twins
twirl twistable twisted twister twisting twisty twitch twitter tycoon tying
tyke udder ultimate ultimatum ultra umbilical umbrella umpire unabashed
unable unadorned unadvised unafraid unaired unaligned unaltered unarmored
unashamed unaudited unawake unaware unbaked unbalance unbeaten unbend unbent
unbiased unbitten unblended unblessed unblock unbolted unbounded unboxed
unbraided unbridle unbroken unbuckled unbundle unburned unbutton uncanny
uncapped uncaring uncertain unchain unchanged uncharted uncheck uncivil
unclad unclaimed unclamped unclasp uncle unclip uncloak unclog unclothed
uncoated uncoiled uncolored uncombed uncommon uncooked uncork uncorrupt
uncounted uncouple uncouth uncover uncross uncrown uncrushed uncured
uncurious uncurled uncut undamaged undated undaunted undead undecided
undefined underage underarm undercoat undercook undercut underdog underdone
underfed underfeed underfoot undergo undergrad underhand underline underling
undermine undermost underpaid underpass underpay underrate undertake
undertone undertook undertow underuse underwear underwent underwire
undesired undiluted undivided undocked undoing undone undrafted undress
undrilled undusted undying unearned unearth unease uneasily uneasy uneatable
uneaten unedited unelected unending unengaged unenvied unequal unethical
uneven unexpired unexposed unfailing unfair unfasten unfazed unfeeling
unfiled unfilled unfitted unfitting unfixable unfixed unflawed unfocused
unfold unfounded unframed unfreeze unfrosted unfrozen unfunded unglazed
ungloved unglue ungodly ungraded ungreased unguarded unguided unhappily
unhappy unharmed unhealthy unheard unhearing unheated unhelpful unhidden
unhinge unhitched unholy unhook unicorn unicycle unified unifier uniformed
uniformly unify unimpeded uninjured uninstall uninsured uninvited union
uniquely unisexual unison unissued unit universal universe unjustly unkempt
unkind unknotted unknowing unknown unlaced unlatch unlawful unleaded
unlearned unleash unless unleveled unlighted unlikable unlimited unlined
unlinked unlisted unlit unlivable unloaded unloader unlocked unlocking
unlovable unloved unlovely unloving unluckily unlucky unmade unmanaged
unmanned unmapped unmarked unmasked unmasking unmatched unmindful unmixable
unmixed unmolded unmoral unmovable unmoved unmoving unnamable unnamed
unnatural unneeded unnerve unnerving unnoticed unopened unopposed unpack
unpadded unpaid unpainted unpaired unpaved unpeeled unpicked unpiloted
unpinned unplanned unplanted unpleased unpledged unplowed unplug unpopular
unproven unquote unranked unrated unraveled unreached unread unreal
unreeling unrefined unrelated unrented unrest unretired unrevised unrigged
unripe unrivaled unroasted unrobed unroll unruffled unruly unrushed unsaddle
unsafe unsaid unsalted unsaved unsavory unscathed unscented unscrew unsealed
unseated unsecured unseeing unseemly unseen unselect unselfish unsent
unsettled unshackle unshaken unshaved unshaven unsheathe unshipped unsightly
unsigned unskilled unsliced unsmooth unsnap unsocial unsoiled unsold
unsolved unsorted unspoiled unspoken unstable unstaffed unstamped unsteady
unsterile unstirred unstitch unstopped unstuck unstuffed unstylish unsubtle
unsubtly unsuited unsure unsworn untagged untainted untaken untamed
untangled untapped untaxed unthawed unthread untidy untie until untimed
untimely untitled untoasted untold untouched untracked untrained untreated
untried untrimmed untrue untruth unturned untwist untying unusable unused
unusual unvalued unvaried unvarying unveiled unveiling unvented unviable
unvisited unvocal unwanted unwarlike unwary unwashed unwatched unweave unwed
unwelcome unwell unwieldy unwilling unwind unwired unwitting unwomanly
unworldly unworn unworried unworthy unwound unwoven unwrapped unwritten
unzip upbeat upchuck upcoming upcountry update upfront upgrade upheaval
upheld uphill uphold uplifted uplifting upload upon upper upright uprising
upriver uproar uproot upscale upside upstage upstairs upstart upstate
upstream upstroke upswing uptake uptight uptown upturned upward upwind
uranium urban urchin urethane urgency urgent urging urologist urology usable
usage useable used uselessly user usher usual utensil utility utilize utmost
utopia utter vacancy vacant vacate vacation vagabond vagrancy vagrantly
vaguely vagueness valiant valid valium valley valuables value vanilla vanish
vanity vanquish vantage vaporizer variable variably varied variety various
varmint varnish varsity varying vascular vaseline vastly vastness veal vegan
veggie vehicular velcro velocity velvet vendetta vending vendor veneering
vengeful venomous ventricle venture venue venus verbalize verbally verbose
verdict verify verse version versus vertebrae vertical vertigo very vessel
vest veteran veto vexingly viability viable vibes vice vicinity victory
video viewable viewer viewing viewless viewpoint vigorous village villain
vindicate vineyard vintage violate violation violator violet violin viper
viral virtual virtuous virus visa viscosity viscous viselike visible visibly
vision visiting visitor visor vista vitality vitalize vitally vitamins
vivacious vividly vividness vixen vocalist vocalize vocally vocation voice
voicing void volatile volley voltage volumes voter voting voucher vowed
vowel voyage wackiness wad wafer waffle waged wager wages waggle wagon wake
waking walk walmart walnut walrus waltz wand wannabe wanted wanting wasabi
washable washbasin washboard washbowl washcloth washday washed washer
washhouse washing washout washroom washstand washtub wasp wasting watch
water waviness waving wavy whacking whacky wham wharf wheat whenever whiff
whimsical whinny whiny whisking whoever whole whomever whoopee whooping
whoops why wick widely widen widget widow width wieldable wielder wife wifi
wikipedia wildcard wildcat wilder wildfire wildfowl wildland wildlife wildly
wildness willed willfully willing willow willpower wilt wimp wince wincing
wind wing winking winner winnings winter wipe wired wireless wiring wiry
wisdom wise wish wisplike wispy wistful wizard wobble wobbling wobbly wok
wolf wolverine womanhood womankind womanless womanlike womanly womb woof
wooing wool woozy word work worried worrier worrisome worry worsening
worshiper worst wound woven wow wrangle wrath wreath wreckage wrecker
wrecking wrench wriggle wriggly wrinkle wrinkly wrist writing written
wrongdoer wronged wrongful wrongly wrongness wrought xbox xerox yahoo yam
yanking yapping yard yarn yeah yearbook yearling yearly yearning yeast
yelling yelp yen yesterday yiddish yield yin yippee yodel yoga yogurt yonder
yoyo yummy zap zealous zebra zen zeppelin zero zestfully zesty zigzagged
zipfile zipping zippy zips zit zodiac zombie zone zoning zookeeper zoologist
zoology zoom
"""
WORDLIST: Tuple[str, ...] = tuple(_WORDLIST_TEXT.split())
WORDLIST_SHA256 = "76e3348ad957cad7d9c5c68873e89410ed998c19f4956367ab52d9aec4eee884"
if (len(WORDLIST) != 7772 or
        hashlib.sha256("\n".join(WORDLIST).encode("ascii")).hexdigest() != WORDLIST_SHA256):
    raise ImportError("FSS3 word list is corrupted")
_WORDSET = frozenset(WORDLIST)
GENERATED_PASSPHRASE_BITS = round(PASSPHRASE_WORDS * math.log2(len(WORDLIST)), 1)


# ---------------------------------------------------------------------------
# Password tools
# ---------------------------------------------------------------------------
def _nfc(password: str) -> str:
    if not isinstance(password, str):
        raise PasswordPolicyError("The password must be text.")
    return unicodedata.normalize("NFC", password)


def check_password_policy(password: str) -> None:
    """Raise PasswordPolicyError unless the password has 12-128 characters.
    This length rule is the only hard block on passwords."""
    length = len(_nfc(password))
    if length < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at least {PASSWORD_MIN_LENGTH} characters.")
    if length > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at most {PASSWORD_MAX_LENGTH} characters.")


def _normalize_passphrase(password: str) -> str:
    """Generated passphrases ignore case, surrounding spaces, and accept
    spaces (or repeated separators) in place of the separator."""
    words = [w for w in re.split(r"[\s\-]+", _nfc(password).strip().lower()) if w]
    return PASSPHRASE_SEPARATOR.join(words)


def _password_bytes(password: str, kind: int) -> bytes:
    if kind == PASSWORD_PASSPHRASE:
        return _normalize_passphrase(password).encode("utf-8")
    return _nfc(password).encode("utf-8")


def generate_characters() -> str:
    """12 random characters from the 94 printable ASCII symbols (~78.7 bits)."""
    return "".join(secrets.choice(_PRINTABLE_ASCII)
                   for _ in range(GENERATED_CHARACTERS_LENGTH))


def generate_passphrase() -> str:
    """6 random words from the embedded word list (~77.5 bits)."""
    return PASSPHRASE_SEPARATOR.join(secrets.choice(WORDLIST)
                                     for _ in range(PASSPHRASE_WORDS))


def _is_generated_passphrase(password: str) -> bool:
    words = _normalize_passphrase(password).split(PASSPHRASE_SEPARATOR)
    return len(words) == PASSPHRASE_WORDS and all(w in _WORDSET for w in words)


# --- strength evaluation ----------------------------------------------------
# Short lists of very common passwords and words. They are deliberately
# small: the evaluator advises, it never blocks.
_COMMON_PASSWORDS = frozenset("""
password passw0rd password1 123456 1234567 12345678 123456789 1234567890
qwerty qwertyuiop asdfgh asdfghjkl zxcvbnm abc123 111111 000000 123123 654321
iloveyou letmein welcome admin administrator monkey dragon master shadow
sunshine princess football baseball superman batman trustno1 starwars login
freedom whatever hello qazwsx michael jordan secret changeme default
ciao ciaociao amore tiamo password123 juventus forzajuve forzanapoli forzainter
forzamilan forzaroma napoli milan inter roma lazio torino fiorentina
""".split())

_COMMON_WORDS = frozenset("""
amore ciao casa sole mare luna cielo stella fiore gatto gatta cane topo cavallo
leone tigre orso lupo volpe aquila pane vino acqua fuoco terra aria vento
neve pioggia notte giorno sera mattina estate inverno autunno primavera
rosso verde blu nero bianco giallo rosa viola oro argento ferro
mamma papa padre madre figlio figlia fratello sorella nonno nonna zio zia
amico amica bello bella dolce felice libero libera vita morte cuore anima
italia italiano italiana roma milano napoli torino firenze venezia bologna
genova palermo bari verona padova trieste catania sicilia sardegna
calcio juve juventus inter milan lazio napoli forza campione
segreto chiave porta finestra scuola lavoro ufficio computer telefono
marco luca andrea matteo francesco giuseppe giovanni antonio mario luigi
paolo alessandro lorenzo davide simone stefano roberto federico riccardo
maria anna giulia francesca sara laura chiara martina sofia elena valentina
alessandra silvia paola federica giorgia alice aurora emma
password admin user utente prova test welcome hello love lover
dragon monkey master shadow sunshine princess summer winter spring autumn
""".split())

_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                  "qwertzuiop", "azertyuiop", "yxcvbnm")


@dataclass(frozen=True)
class PasswordEvaluation:
    level: str                 # "weak", "medium" or "strong"
    bits: float                # conservative estimate of guessing work
    notes: Tuple[str, ...] = _dc_field(default_factory=tuple)


_VOWELS = frozenset("aeiouy\u00e0\u00e8\u00e9\u00ec\u00f2\u00f9")


def _class_size(ch: str) -> int:
    if ch.isascii():
        if ch.isdigit():
            return 10
        if ch.isalpha():
            return 26
        return 33
    return 100


def _classes(password: str) -> int:
    kinds = set()
    for ch in password:
        if not ch.isascii():
            kinds.add("other")
        elif ch.isdigit():
            kinds.add("digit")
        elif ch.isalpha():
            kinds.add("upper" if ch.isupper() else "lower")
        else:
            kinds.add("symbol")
    return max(len(kinds), 1)


def _pronounceable(run: str) -> bool:
    """Looks like a word of some language (vowels, no long consonant runs)."""
    vowels = sum(1 for c in run if c in _VOWELS)
    if vowels * 100 < len(run) * 35:
        return False
    consonants = vowel_run = 0
    for c in run:
        if c in _VOWELS:
            consonants, vowel_run = 0, vowel_run + 1
        else:
            consonants, vowel_run = consonants + 1, 0
        if consonants > 3 or vowel_run > 3:
            return False
    return True


def _word_case(chunk: str) -> bool:
    """Words are typed lower case, upper case or Capitalised; random
    mixed case (e.g. 'qMdK') is not treated as a word."""
    return chunk == chunk.lower() or chunk == chunk.upper() or chunk == chunk.capitalize()


def _match_at(pw: str, lower: str, i: int) -> Tuple[int, float, str]:
    """Longest recognised pattern starting at position i:
    (length, cost in bits, kind). Length 0 means no pattern."""
    best = (0, 0.0, "")
    n = len(lower)
    # dictionary words (3+ letters)
    for j in range(min(n, i + 20), i + 2, -1):
        piece = lower[i:j]
        if not _word_case(pw[i:j]):
            continue
        if piece in _COMMON_PASSWORDS:
            best = max(best, (j - i, 8.0, "common"), key=lambda m: m[0])
            break
        if piece in _COMMON_WORDS:
            best = max(best, (j - i, 9.0, "word"), key=lambda m: m[0])
            break
        if piece in _WORDSET:
            best = max(best, (j - i, math.log2(len(WORDLIST)), "word"), key=lambda m: m[0])
            break
    # unknown but word-like letter run (any language): about 4 million words
    # (a letter run ends at a non-letter or at a camelCase boundary)
    j = i + 1 if pw[i].isalpha() else i
    while j < n and pw[j].isalpha() and not (pw[j].isupper() and pw[j - 1].islower()):
        j += 1
    starts_word = i == 0 or not pw[i - 1].isalpha() or (pw[i].isupper() and pw[i - 1].islower())
    if starts_word and j - i > best[0] and _word_case(pw[i:j]) and _pronounceable(lower[i:j]):
        if j - i >= 4:
            best = (j - i, 16.0, "word")   # about 65,000 common words
        elif j - i >= 2 and (i == 0 or pw[i - 1].isspace()) and (j == n or pw[j].isspace()):
            best = (j - i, 10.0, "word")   # short word between spaces: 'la', 'mia', 'of'

    # years 1900-2099
    piece = lower[i:i + 4]
    if len(piece) == 4 and piece.isdigit() and 1900 <= int(piece) <= 2099:
        if best[0] < 4:
            best = (4, math.log2(200), "year")
    # repeated character
    j = i
    while j < n and lower[j] == lower[i]:
        j += 1
    if j - i >= 3 and j - i > best[0]:
        best = (j - i, math.log2(95) + math.log2(j - i), "repeat")
    # ascending / descending runs (abcd, 4321)
    for step in (1, -1):
        j = i + 1
        while j < n and ord(lower[j]) - ord(lower[j - 1]) == step:
            j += 1
        if j - i >= 3 and j - i > best[0]:
            best = (j - i, math.log2(95) + math.log2(j - i) + 1, "sequence")
    # keyboard rows
    for row in _KEYBOARD_ROWS:
        for text in (row, row[::-1]):
            j = i
            while j < n and j - i < len(text) and lower[i:j + 1] in text:
                j += 1
            if j - i >= 4 and j - i > best[0]:
                best = (j - i, math.log2(len(_KEYBOARD_ROWS) * 20) + math.log2(j - i), "keyboard")
    return best


def evaluate_password(password: str) -> PasswordEvaluation:
    """Conservative strength estimate of a password typed by the user.
    Advisory only: it never blocks. Levels: weak < 50 bits, medium 50-69,
    strong >= 70. Generated passwords do not need it: their strength is
    known by construction (GENERATED_CHARACTERS_BITS, GENERATED_PASSPHRASE_BITS)."""
    pw = _nfc(password)
    notes: List[str] = []
    if not pw:
        return PasswordEvaluation("weak", 0.0, ("Empty password.",))
    if len(pw) < PASSWORD_MIN_LENGTH:
        notes.append(f"Shorter than {PASSWORD_MIN_LENGTH} characters: it will be refused.")
    lower = pw.lower()
    if lower in _COMMON_PASSWORDS or _normalize_passphrase(pw) in _COMMON_PASSWORDS:
        return PasswordEvaluation("weak", 8.0, tuple(notes + ["Very common password."]))
    mix_bits = math.log2(_classes(pw))
    bits = 0.0
    seen_kinds = set()
    separators_used = set()
    i = 0
    while i < len(pw):
        length, cost, kind = _match_at(pw, lower, i)
        if length:
            chunk = pw[i:i + length]
            if kind == "word" and chunk != chunk.lower():
                cost += 1.0  # capitalisation
            bits += cost
            seen_kinds.add(kind)
            i += length
            continue
        ch = pw[i]
        if not ch.isalnum() and ch in separators_used:
            bits += 1.0  # the same separator again, e.g. between words
        else:
            bits += math.log2(_class_size(ch)) + mix_bits
            if not ch.isalnum():
                separators_used.add(ch)
        i += 1
    if "common" in seen_kinds or "word" in seen_kinds:
        notes.append("Contains common words or names.")
    if "year" in seen_kinds:
        notes.append("Contains a year.")
    if seen_kinds & {"repeat", "sequence", "keyboard"}:
        notes.append("Contains repetitions, sequences or keyboard patterns.")
    bits = round(bits, 1)
    if len(pw) < PASSWORD_MIN_LENGTH or bits < WEAK_BELOW_BITS:
        level = "weak"
    elif bits < STRONG_FROM_BITS:
        level = "medium"
    else:
        level = "strong"
    return PasswordEvaluation(level, bits, tuple(notes))




# --- container (password mode) ------------------------------------------------
@dataclass(frozen=True)
class _Parsed:
    content_type: int
    password_kind: int
    argon2: Tuple[int, int, int]
    salt: bytes
    check: bytes
    nonce: bytes
    header: bytes
    body: bytes


def is_fss3(data) -> bool:
    return bytes(data[:4]) == FSS3_MAGIC


def _fixed_prefix(mode: int, content_type: int) -> bytes:
    return _COMMON.pack(FSS3_MAGIC, FSS3_FORMAT_VERSION, mode, _SUITE_FOR_MODE[mode], content_type)


def _parse(data: bytes) -> _Parsed:
    data = bytes(data)
    if len(data) < _COMMON.size or data[:4] != FSS3_MAGIC:
        raise UnsupportedFormatError("This is not an FSS3 container.")
    if len(data) > MAX_FSS3_CONTAINER:
        raise UnsupportedFormatError("The container exceeds the size limit.")
    magic, version, mode, suite, content_type = _COMMON.unpack_from(data)
    if version != FSS3_FORMAT_VERSION:
        raise UnsupportedFormatError('This FSS3 version is not supported. Update QRVaultLink.')
    if mode not in _SUITE_FOR_MODE or suite != _SUITE_FOR_MODE[mode]:
        raise UnsupportedFormatError("Unsupported FSS3 mode or algorithm suite.")
    if content_type not in _CONTENT_TYPES:
        raise UnsupportedFormatError("Unsupported FSS3 content type.")
    if mode == MODE_KEYS:
        raise UnsupportedFormatError('This content was encrypted with keys. Open it in File Secure Suite 3.')
    if content_type not in _APP_CONTENT_TYPES:
        raise UnsupportedFormatError(('This is a key or a message with attached files. Open it in File Secure Suite '
                                      '3.'))
    if len(data) < HEADER_SIZE_PASSWORD + TAG_SIZE:
        raise UnsupportedFormatError("The container is truncated.")
    pos = _COMMON.size
    kind, memory, passes, lanes = _PASSWORD_BLOCK.unpack_from(data, pos)
    pos += _PASSWORD_BLOCK.size
    if kind not in _PASSWORD_KINDS:
        raise UnsupportedFormatError("Unsupported password kind.")
    if not (ARGON2_MEMORY_RANGE[0] <= memory <= ARGON2_MEMORY_RANGE[1]
            and ARGON2_PASSES_RANGE[0] <= passes <= ARGON2_PASSES_RANGE[1]
            and ARGON2_LANES_RANGE[0] <= lanes <= ARGON2_LANES_RANGE[1]
            and memory >= 8 * lanes):
        raise UnsupportedFormatError("Unsupported key-derivation parameters.")
    salt = data[pos:pos + SALT_SIZE]
    pos += SALT_SIZE
    check = data[pos:pos + CHECK_SIZE]
    pos += CHECK_SIZE
    nonce = data[pos:pos + NONCE_SIZE]
    pos += NONCE_SIZE
    body = data[pos:]
    if not TAG_SIZE <= len(body) <= _MAX_PLAINTEXT[content_type] + TAG_SIZE:
        raise UnsupportedFormatError("Invalid FSS3 content size.")
    return _Parsed(content_type, kind, (memory, passes, lanes), salt, check, nonce,
                   data[:pos], body)


def fss3_content_type(data: bytes) -> int:
    """Content type from the public header (raises if this app cannot open it)."""
    return _parse(data).content_type


def _kdf_info(purpose: bytes, prefix: bytes) -> bytes:
    return FSS3_MAGIC + bytes([len(purpose)]) + purpose + prefix


def _derive(ikm: bytes, salt: bytes, prefix: bytes) -> Tuple[bytes, bytes]:
    """AES key and check value, from independent HKDF-SHA-256 outputs."""
    key = HKDF(hashes.SHA256(), KEY_SIZE, salt, _kdf_info(b"aes-256-gcm key", prefix)).derive(ikm)
    check = HKDF(hashes.SHA256(), CHECK_SIZE, salt, _kdf_info(b"check value", prefix)).derive(ikm)
    return key, check


def _argon2(password_bytes: bytes, salt: bytes, params: Tuple[int, int, int]) -> bytes:
    memory, passes, lanes = params
    return Argon2id(salt=salt, length=KEY_SIZE, iterations=passes, lanes=lanes,
                    memory_cost=memory).derive(password_bytes)


def _check_plaintext(content_type: int, plaintext: bytes) -> None:
    if len(plaintext) > _MAX_PLAINTEXT[content_type]:
        raise FSS3Error("The content exceeds the size limit for its type.")
    if content_type == CONTENT_TEXT:
        try:
            plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise FSS3Error("Text content must be UTF-8.") from None
    else:
        pos = plaintext[:FSS3_MAX_FILE_NAME_BYTES + 1].find(b"\x00")
        if pos <= 0:
            raise DamagedDataError("The file name inside the container is not valid.")
        try:
            plaintext[:pos].decode("utf-8")
        except UnicodeDecodeError:
            raise DamagedDataError("The file name inside the container is not valid.") from None


def fss3_encrypt(plaintext: bytes, content_type: int, password: str,
                 password_kind: int = PASSWORD_FREE) -> bytes:
    """Password mode. password_kind is PASSWORD_PASSPHRASE only for an unmodified
    passphrase from generate_passphrase(); anything else is PASSWORD_FREE."""
    if content_type not in _APP_CONTENT_TYPES:
        raise FSS3Error("Unknown content type.")
    if password_kind not in _PASSWORD_KINDS:
        raise FSS3Error("Unknown password kind.")
    check_password_policy(password)
    if password_kind == PASSWORD_PASSPHRASE and not _is_generated_passphrase(password):
        raise PasswordPolicyError("This is not a generated passphrase.")
    plaintext = bytes(plaintext)
    _check_plaintext(content_type, plaintext)
    salt = secrets.token_bytes(SALT_SIZE)
    params = (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES)
    prefix = _fixed_prefix(MODE_PASSWORD, content_type)
    head = prefix + _PASSWORD_BLOCK.pack(password_kind, *params) + salt
    ikm = _argon2(_password_bytes(password, password_kind), salt, params)
    key, check = _derive(ikm, salt, prefix)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = head + check + nonce
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def fss3_decrypt(container: bytes, password: str) -> Tuple[int, bytes]:
    """Open a password container. Returns (content_type, plaintext). The check
    value tells a wrong password apart from damaged data before the content is
    touched; nothing partial is ever returned."""
    p = _parse(container)
    if not password:
        raise FSS3Error("This content is protected with a password.")
    if len(_nfc(password)) > PASSWORD_MAX_LENGTH:
        raise WrongSecretError('The password is not correct.')
    prefix = p.header[:_COMMON.size]
    ikm = _argon2(_password_bytes(password, p.password_kind), p.salt, p.argon2)
    key, check = _derive(ikm, p.salt, prefix)
    if not hmac.compare_digest(check, p.check):
        raise WrongSecretError('Wrong password.')
    try:
        plaintext = AESGCM(key).decrypt(p.nonce, p.body, p.header)
    except InvalidTag:
        raise DamagedDataError('The content is damaged or has been altered.') from None
    try:
        _check_plaintext(p.content_type, plaintext)
    except FSS3Error:
        raise DamagedDataError("The decrypted content is not valid for its type.") from None
    return p.content_type, plaintext


def fss3_file_plaintext(name: str, data: bytes) -> bytes:
    """Plaintext of a file container, as File Secure Suite writes it: name | 0x00 | bytes."""
    raw = name.replace("\\", "/").rsplit("/", 1)[-1].encode("utf-8")
    if not 0 < len(raw) <= FSS3_MAX_FILE_NAME_BYTES or b"\x00" in raw:
        raise FSS3Error("Invalid file name.")
    return raw + b"\x00" + bytes(data)


PAYLOAD_TEXT, PAYLOAD_FILE = 0, 1


def password_problem(password: str) -> Optional[str]:
    """The only hard rule (as in File Secure Suite 3): 12-128 characters.
    None if acceptable, else the reason."""
    try:
        check_password_policy(password or '')
    except PasswordPolicyError as e:
        return str(e)
    return None


# --- Legacy FSS1 (QRVaultLink 1.0): decryption only, password mode -----------
#
# password: 'FSS1' + version(1) + hash_len(4) + SHA-256(32) + salt(16) + nonce(12) + ct+tag
# RSA:      'FSS1' + version(1) + hash_len(4) + SHA-256(32) + key_len(2) + wrapped key
#           + salt(16) + nonce(12) + ct+tag   (recognised only, to explain: keys are not used)
# New content is never written in this format (the plaintext hash is not encrypted).

FSS1_PBKDF2_ITERATIONS = 600000


def _fss1_password_key(password: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=FSS1_PBKDF2_ITERATIONS).derive(password.encode('utf-8'))


def fss1_algorithm(blob: bytes) -> int:
    """1 = password, 2 = RSA, guessed from the layout (the format has no flag)."""
    if len(blob) < 41 + 2 or not blob.startswith(b'FSS1') or blob[4] != 1:
        raise VaultError('This is not a QR code of QRVaultLink 1.0.')
    key_len = int.from_bytes(blob[41:43], 'big')
    if 512 <= key_len <= 1024 and len(blob) >= 43 + key_len + 28 + 16:
        return 2
    return 1


def fss1_decrypt(blob: bytes, password: Optional[str] = None) -> bytes:
    if fss1_algorithm(blob) != 1:
        raise VaultError(FSS1_RSA_MESSAGE)
    if struct.unpack('>I', blob[5:9])[0] != 32:
        raise VaultError('The content is damaged.')
    expected = blob[9:41]
    if not password:
        raise VaultError('This content is protected with a password.')
    salt, nonce, ct = blob[41:57], blob[57:69], blob[69:]
    key = _fss1_password_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, None)
    except Exception:
        raise VaultError('Wrong password or damaged data.')
    if hashlib.sha256(plaintext).digest() != expected:
        raise VaultError('The integrity check failed. The content is damaged.')
    return plaintext


FSS1_RSA_MESSAGE = (('These QR codes were made with QRVaultLink 1.0 for a public key (RSA). Open '
                     'them with QRVaultLink 1.0.'))
KEYS_MESSAGE = (('These QR codes were made with an earlier QRVaultLink for a public key (RSA). '
                 'This version does not use keys.'))
FSS2_MESSAGE = (('This content uses the FSS2 format of an earlier QRVaultLink. Open it in File '
                 'Secure Suite 3 on a computer.'))


# ---------------------------------------------------------------------------
# Texts of the ecosystem (File Secure Suite 3, SonarLink, QRVaultLink)
# The same code is in the three desktop apps (and in Java in the three mobile apps):
# a text copied from a normal QR reader (QRVaultLink QR) or from a normal ggwave
# receiver (SonarLink packets) gives back the FSS3 container, or the content when
# it was not encrypted. The formats of QR codes and packets do not change.
# ---------------------------------------------------------------------------

ECO_B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
ECO_MAX_BLOB = 300 * 1024
ECO_MAX_TEXT = 2 * 1024 * 1024
_ECO_SL_CHAT = re.compile(r'SL3\|([AKR])\|([a-z2-9]{2})([1-9])([1-9])\|([A-Za-z0-9+/=]*)')
_ECO_SL_HEAD = re.compile(r'SL3\|H\|([A-Z0-9]{2,4})\|(\d{2})\|([0-9a-fA-F]{64})')
_ECO_SL_DATA = re.compile(r'SL3\|D\|(\d{2})\|([A-Za-z0-9+/=]+)')


class EcoTextError(ValueError):
    """A SonarLink or QRVaultLink text that cannot be used (incomplete, damaged, old)."""


def _eco_b45decode(text: str) -> bytes:
    out = bytearray()
    try:
        for i in range(0, len(text), 3):
            chunk = text[i:i + 3]
            vals = [ECO_B45.index(c) for c in chunk]
            if len(vals) == 3:
                n = vals[0] + vals[1] * 45 + vals[2] * 2025
                if n > 0xFFFF:
                    raise ValueError
                out += bytes((n >> 8, n & 0xFF))
            elif len(vals) == 2:
                n = vals[0] + vals[1] * 45
                if n > 0xFF:
                    raise ValueError
                out.append(n)
            else:
                raise ValueError
    except ValueError:
        raise EcoTextError('The text of the QR code is damaged. Copy it again from the QR reader.') from None
    return bytes(out)


def _eco_gunzip(data: bytes) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, ECO_MAX_BLOB + 1)
    if len(out) > ECO_MAX_BLOB or d.unconsumed_tail:
        raise EcoTextError('The QR content is too large.')
    return out


def _eco_name(raw: str) -> str:
    name = (raw or '').replace('\\', '/').split('/')[-1]
    name = ''.join('_' if ord(c) < 32 or c in '<>:"/\\|?*\x7f' else c for c in name).strip().rstrip('.')
    return name if name not in ('', '..') else 'file'


def _eco_check_fss3(blob: bytes, source: str, allow_fss2: bool = False) -> bytes:
    if blob[:4] == b'FSS2':
        if allow_fss2:
            return blob
        raise EcoTextError((f"This content uses the FSS2 format of an earlier {source}. Open it in File Secure "
                            'Suite 3 on a computer.'))
    if blob[:4] != b'FSS3' or len(blob) < 8:
        raise EcoTextError(f"This {source} text does not contain FSS3 content.")
    return blob


def _eco_qr_blocks(text: str):
    """[(meta, body)] for every QRVaultLink QR text in the paste."""
    blocks, meta, body = [], None, []
    for line in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        head = None
        s = line.strip()
        if s.startswith('{') and s.endswith('}') and '"id"' in s:
            try:
                head = json.loads(s)
            except ValueError:
                head = None
        if isinstance(head, dict) and 'q' in head:
            if meta is not None:
                blocks.append((meta, ''.join(body)))
            meta, body = head, []
        elif meta is not None:
            body.append(line.replace('\x00', ''))
    if meta is not None:
        blocks.append((meta, ''.join(body)))
    return blocks


def _eco_qr(blocks, allow_fss2: bool = False) -> dict:
    groups = {}
    for meta, body in blocks:
        if meta.get('q') == 1 or meta.get('v') == 1:
            raise EcoTextError(('This is a QR code of QRVaultLink 1.0. Add its picture in QR pictures and '
                                'videos.'))
        if meta.get('q') != 2:
            raise EcoTextError('Unknown QRVaultLink QR code.')
        if meta.get('f') == 1:
            raise EcoTextError('This is a single frame of an animated QR. Read the whole animation from '
                               'the video or with the webcam.')
        i, t = meta.get('i'), meta.get('t')
        if not isinstance(i, int) or not isinstance(t, int) or not 1 <= i <= t <= 120:
            raise EcoTextError('The text of the QR code has invalid numbers.')
        g = groups.setdefault(str(meta.get('id', ''))[:64], {'meta': meta, 't': t, 'parts': {}})
        if g['t'] != t:
            raise EcoTextError('These parts belong to different sets.')
        g['parts'][i] = body.rstrip('\n')
    complete = [g for g in groups.values() if len(g['parts']) == g['t']]
    if not complete:
        g = next(iter(groups.values()))
        missing = [n for n in range(1, g['t'] + 1) if n not in g['parts']]
        shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
        raise EcoTextError((f"Only {len(g['parts'])} of {g['t']} QR codes of this set were pasted. Still missing: {shown}. Paste "
                            'all of them together.'))
    if len(complete) > 1:
        raise EcoTextError('The text contains more than one set of QR codes. Paste one set at a time.')
    g = complete[0]
    meta = g['meta']
    if meta.get('e') == 'b45':
        blob = b''.join(_eco_b45decode(g['parts'][n]) for n in range(1, g['t'] + 1))
    else:
        try:
            blob = base64.b64decode(''.join(g['parts'][n] for n in range(1, g['t'] + 1)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The text of the QR code is damaged. Copy it again from the QR reader.') from None
    if len(blob) > ECO_MAX_BLOB:
        raise EcoTextError('The QR content is too large.')
    if hashlib.sha256(blob).hexdigest()[:16] != str(meta.get('h', '')):
        raise EcoTextError('The text failed the integrity check. Copy it again from the QR reader.')
    alg = meta.get('a')
    if alg == 'R':
        raise EcoTextError(('These QR codes were made with an earlier QRVaultLink for a public key (RSA). '
                            'This version does not use keys.'))
    if alg == 'A':
        return {'source': 'QRVaultLink', 'container': _eco_check_fss3(blob, 'QRVaultLink', allow_fss2)}
    if alg != 'N':
        raise EcoTextError('Unknown QR content.')
    data = _eco_gunzip(blob) if meta.get('c') == 1 else blob
    is_file = meta.get('k') == 'f'
    return {'source': 'QRVaultLink', 'plain': data, 'file': is_file,
            'name': _eco_name(str(meta.get('n', ''))) if is_file else ''}


def _eco_qr_repair(text: str, allow_fss2: bool = False) -> Optional[dict]:
    """A QR text changed by the reader that copied it: header and data joined in one line, line
    breaks turned into spaces, curly quotes, non-breaking spaces. Every attempt must pass the
    SHA-256 of the set, so a wrong repair is never accepted. None if this is no QR text."""
    text = re.sub('[\u200b\u200e\u200f\u2060\ufeff\x00]', '', text)
    text = re.sub('[\u00a0\u202f\u2007]', ' ', text)
    decoder = json.JSONDecoder()
    versions = [text]
    if re.search('[\u201c\u201d\u201e\u00ab\u00bb]', text):
        versions.append(re.sub('[\u201c\u201d\u201e\u00ab\u00bb]', '"', text))
    problem = None
    for version in versions:
        found, pos = [], version.find('{')           # (start, end of the header, header)
        tries = 0
        while pos >= 0 and len(found) <= 120 and tries < 500:
            tries += 1
            try:
                head, end = decoder.raw_decode(version, pos)
            except ValueError:
                head, end = None, pos + 1
            if isinstance(head, dict) and 'q' in head and 'id' in head:
                found.append((pos, end, head))
            else:
                end = pos + 1
            pos = version.find('{', end)
        if not found:
            continue
        stops = [f[0] for f in found[1:]] + [len(version)]
        raw = [(head, version[end:stop]) for (_start, end, head), stop in zip(found, stops)]
        for lead in (True, False):                   # the line break after the header became a space?
            for tail in ('keep', 'strip', 'pad', 'strip+pad'):   # spaces at the end of the data
                blocks = []
                for head, body in raw:
                    body = body.replace('\r', '')
                    if lead and body[:1] in (' ', '\n'):
                        body = body[1:]
                    body = body.replace('\n', '')
                    if tail.startswith('strip'):
                        body = body.rstrip(' ')
                    if tail.endswith('pad') and len(body) % 3:
                        body += ' ' * (3 - len(body) % 3)
                    blocks.append((head, body))
                try:
                    return _eco_qr(blocks, allow_fss2)
                except EcoTextError as e:
                    problem = problem or e
    if problem:
        raise problem
    return None


def _eco_sonarlink(text: str, allow_fss2: bool = False) -> dict:
    heads = _ECO_SL_HEAD.findall(text)
    datas = _ECO_SL_DATA.findall(text)
    if heads or datas:
        if not heads:
            raise EcoTextError(('The first SonarLink packet (SL3|H) is missing. Paste all the packets, from the'
                                ' first to the last.'))
        kind, count, digest = heads[-1]
        if kind in ('PUB', 'PRV') or (kind == 'FS2' and not allow_fss2):
            raise EcoTextError(('This was sent by an earlier SonarLink with the FSS2 format or RSA keys. An '
                                'FSS2 file can be opened in File Secure Suite 3 on a computer.'))
        count = int(count)
        parts = {}
        for index, piece in datas:
            index = int(index)
            if index < count:
                parts[index] = piece
        missing = [n + 1 for n in range(count) if n not in parts]
        if missing:
            shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
            raise EcoTextError((f"Only {count - len(missing)} of {count} SonarLink packets were pasted. Still missing: {shown}. Ask the "
                                'sender to repeat the transmission.'))
        try:
            payload = base64.b64decode(''.join(parts[n] for n in range(count)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The SonarLink packets are damaged. Ask the sender to repeat the transmission.') from None
        if hashlib.sha256(payload).hexdigest() != digest.lower():
            raise EcoTextError(('The integrity check failed because a packet was received incorrectly. Ask the '
                                'sender to repeat the transmission.'))
        if kind in ('FS3', 'FS2'):
            return {'source': 'SonarLink', 'container': _eco_check_fss3(payload, 'SonarLink', allow_fss2)}
        if kind == 'TXT':
            name, sep, data = payload.partition(b'\x00')
            if not sep:
                raise EcoTextError('The SonarLink file has no name.')
            return {'source': 'SonarLink', 'plain': data, 'file': True,
                    'name': _eco_name(name.decode('utf-8', errors='replace'))}
        raise EcoTextError(f'Unknown SonarLink content ({kind}).')
    chats = _ECO_SL_CHAT.findall(text)
    messages = {}
    for kind, mid, i, n, piece in chats:
        m = messages.setdefault(mid, {'kind': kind, 'n': int(n), 'parts': {}})
        if m['n'] != int(n) or m['kind'] != kind:
            raise EcoTextError('These packets belong to different SonarLink messages.')
        m['parts'][int(i)] = piece
    complete = [m for m in messages.values() if len(m['parts']) == m['n']]
    if not complete:
        m = next(iter(messages.values()))
        missing = [k for k in range(1, m['n'] + 1) if k not in m['parts']]
        raise EcoTextError((f"Only {len(m['parts'])} of {m['n']} packets of this SonarLink message were pasted. Still missing: "
                            f"{', '.join((str(k) for k in missing))}."))
    if len(complete) > 1:
        raise EcoTextError('The text contains more than one SonarLink message. Paste one at a time.')
    m = complete[0]
    if m['kind'] in ('K', 'R'):
        raise EcoTextError(('This message comes from an RSA chat of an earlier SonarLink. This version does'
                            ' not use keys.'))
    try:
        blob = base64.b64decode(''.join(m['parts'][k] for k in range(1, m['n'] + 1)), validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The SonarLink packets are damaged. Ask the sender to repeat the transmission.') from None
    return {'source': 'SonarLink', 'container': _eco_check_fss3(blob, 'SonarLink', allow_fss2)}


def eco_parse(text, allow_fss2: bool = False) -> Optional[dict]:
    """None if the text is neither SonarLink packets nor a QRVaultLink QR text.
    Otherwise {'source', 'container': FSS3 bytes} or, when it was not encrypted,
    {'source', 'plain': bytes, 'file': bool, 'name': str}. EcoTextError if it is
    one of them but incomplete, damaged or from an older version. allow_fss2 (File
    Secure Suite 3 desktop, which still reads FSS2): an old FSS2 container is returned."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    if 'SL3|' in text and (_ECO_SL_HEAD.search(text) or _ECO_SL_DATA.search(text)
                           or _ECO_SL_CHAT.search(text)):
        return _eco_sonarlink(text, allow_fss2)
    if '"q"' in text and '"id"' in text:
        blocks = _eco_qr_blocks(text)
        if blocks:
            try:
                return _eco_qr(blocks, allow_fss2)
            except EcoTextError as first:
                try:
                    repaired = _eco_qr_repair(text, allow_fss2)
                except EcoTextError:
                    repaired = None
                if repaired is None:
                    raise first
                return repaired
    if '{' in text and re.search('["\u201c\u201d\u201e\u00ab\u00bb]q["\u201c\u201d\u201e\u00ab\u00bb]', text):
        return _eco_qr_repair(text, allow_fss2)
    return None


ECO_BEGIN = '-----BEGIN FSS3 MESSAGE-----'
ECO_END = '-----END FSS3 MESSAGE-----'


def eco_fss3_armor(container: bytes) -> str:
    """The FSS3 block (as File Secure Suite 3 writes it): Base64 in lines of 76 characters."""
    body = base64.b64encode(bytes(container)).decode('ascii')
    lines = [body[i:i + 76] for i in range(0, len(body), 76)]
    return '\n'.join([ECO_BEGIN, *lines, ECO_END]) + '\n'


def eco_fss3_from_text(text) -> Optional[bytes]:
    """The FSS3 container of an FSS3 block (also inside a longer text, also quoted with '>')
    or of a one-line Base64; None if the text holds neither."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    start = text.find(ECO_BEGIN)
    if start >= 0:
        end = text.find(ECO_END, start + len(ECO_BEGIN))
        if end < 0:
            raise EcoTextError('The FSS3 message is incomplete. Copy it again, including the END line.')
        lines = text[start + len(ECO_BEGIN):end].splitlines()
        body = ''.join(re.sub(r'^[\s>]*', '', line).strip() for line in lines)
    else:
        body = ''.join(text.split())
        if not body.startswith('RlNTM'):          # Base64 of "FSS3" / "FSS2"
            return None
    try:
        data = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The FSS3 message is damaged. Copy it again.') from None
    if data[:4] not in (b'FSS3', b'FSS2'):
        return None
    return data


def eco_read_text(text) -> Optional[dict]:
    """Any text of the ecosystem: an FSS3 block or Base64, SonarLink packets, a QRVaultLink
    QR text. Same result as eco_parse (source 'FSS3' for a block); None if none of them."""
    container = eco_fss3_from_text(text)
    if container is not None:
        return {'source': 'FSS3', 'container': _eco_check_fss3(container, 'FSS3')}
    return eco_parse(text)


def fss3_ready_container(kind: str, data: bytes) -> Optional[bytes]:
    """Content already encrypted with a password in FSS3 (an FSS3 block typed or pasted as the
    text, or an .fss3 file): QRVaultLink carries it as it is, with no second encryption."""
    try:
        if kind == 'text':
            text = data.decode('utf-8', errors='replace').strip()
            if text.startswith(ECO_BEGIN) and text.endswith(ECO_END):
                c = eco_fss3_from_text(text)
            elif '\n' not in text and ' ' not in text:
                c = eco_fss3_from_text(text)
            else:
                c = None
        else:
            c = bytes(data) if bytes(data[:4]) == b'FSS3' else None
    except EcoTextError:
        return None
    if c is None or c[:4] != b'FSS3' or len(c) < 8 or c[5] != 1 or c[7] not in (CONTENT_TEXT, CONTENT_FILE):
        return None
    return c


def prepare_fss3_container(container: bytes, profile: str) -> dict:
    limit = PROFILES[profile]['max_source']
    if len(container) > limit:
        raise VaultError(f"The content is {human_size(len(container))}. The limit for this kind of QR code is {human_size(limit)}.")
    encrypted_kind(container)
    return _finish_prepare(container, 'A', profile)


def encrypted_kind(blob: bytes) -> None:
    """Checks that an encrypted blob is something this version can open (FSS3 with a
    password): raises a clear message for FSS2 or anything else."""
    if bytes(blob[:4]) == b'FSS2':
        raise VaultError(FSS2_MESSAGE)
    reason = fss_only_reason(blob)
    if reason:
        raise VaultError(reason)
    fss3_content_type(blob)


PUBLIC_KEY_BEGIN = '-----BEGIN FSS3 PUBLIC KEY-----'
PUBLIC_KEY_MESSAGE = ('This is a public key and not encrypted content. Add it to Contacts in File Secure '
                      'Suite 3.')


def fss_only_reason(blob: bytes) -> str:
    """Why this FSS3 content opens only in File Secure Suite 3 (from its public header);
    '' when QRVaultLink can open it, or when it is not FSS3 at all."""
    head = bytes(blob[:8])
    if len(head) < 8 or head[:4] != FSS3_MAGIC:
        return ''
    if head[5] == MODE_KEYS:
        return ('This content was encrypted with keys and QRVaultLink cannot open it. Use File Secure '
                'Suite 3 with your private key.')
    if head[7] == CONTENT_PRIVATE_KEY:
        return 'This is a private key and not encrypted content. Use it in File Secure Suite 3.'
    if head[7] == CONTENT_PUBLIC_KEY:
        return PUBLIC_KEY_MESSAGE
    if head[7] == CONTENT_MESSAGE:
        return ('This message has attached files and QRVaultLink cannot open it. Open it in File Secure '
                'Suite 3 or FSS3 Mobile with the same password.')
    return ''


# ---------------------------------------------------------------------------
# File names and content checks (as in SonarLink)
# ---------------------------------------------------------------------------

NAME_MAX_BYTES = 120


def transfer_name(name: str) -> str:
    """A file name carried with the content: no folders, safe characters,
    at most NAME_MAX_BYTES bytes, extension kept."""
    name = os.path.basename(name.replace('\\', '/'))
    name = ''.join(c if c.isprintable() and c not in '<>:"/\\|?*' else '_' for c in name).strip()
    stem, ext = os.path.splitext(name or 'file')
    while len((stem + ext).encode('utf-8')) > NAME_MAX_BYTES and stem:
        stem = stem[:-1]
    stem = stem.strip(' .') or 'file'
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {f'{p}{n}' for p in ('COM', 'LPT') for n in range(1, 10)}
    if stem.split('.')[0].upper() in reserved:
        stem = '_' + stem
    return stem + ext


def file_stem(name: str) -> str:
    """The part of a name used in QR file names: safe for every file system."""
    stem = os.path.splitext(transfer_name(name))[0]
    stem = re.sub(r'[^\w.-]+', '_', stem, flags=re.UNICODE).strip('._')[:60]
    return stem or 'file'


def contains_private_key(data: bytes) -> bool:
    return b'PRIVATE KEY' in data or b'PRIVATE-KEY' in data


def private_key_unprotected(data: bytes) -> bool:
    """True if the data holds a private key WITHOUT its own password. A private key never
    travels like that: it must be exported from File Secure Suite with a password first."""
    return contains_private_key(data) and not (b'BEGIN ENCRYPTED PRIVATE KEY' in data
                                               or b'Proc-Type: 4,ENCRYPTED' in data)


UNPROTECTED_KEY_MESSAGE = (('This private key has no password of its own. Protect it with a password in '
                            'File Secure Suite, then try again.'))


EXECUTABLE_EXTS = {
    '.exe', '.com', '.scr', '.pif', '.cpl', '.msi', '.msix', '.msp', '.dll', '.ocx', '.sys', '.drv',
    '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.reg',
    '.lnk', '.url', '.scf',
    '.sh', '.bash', '.command', '.app', '.bin', '.run', '.elf', '.apk', '.jar', '.deb', '.rpm',
    '.py', '.pyc', '.pyw', '.pl', '.rb', '.php',
}
MACRO_OFFICE_EXTS = {'.docm', '.dotm', '.xlsm', '.xltm', '.xlsb', '.xlam',
                     '.pptm', '.potm', '.ppam', '.sldm'}
ARCHIVE_EXTS = {'.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.iso', '.cab'}


def _looks_executable(data: bytes) -> bool:
    if data[:2] == b'MZ' or data[:4] == b'\x7fELF' or data[:2] == b'#!':
        return True
    return data[:4] in (b'\xca\xfe\xba\xbe', b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf',
                        b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe')


def ensure_not_executable(name: str, data: bytes):
    """Blocks programs and scripts, by extension and by file signature (so renaming
    does not help)."""
    ext = os.path.splitext(name)[1].lower()
    if ext in EXECUTABLE_EXTS or _looks_executable(data):
        raise VaultError(('Programs and scripts are not accepted for security reasons. Choose a document,'
                          ' a picture, a key or another ordinary file.'))


def risky_file_note(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    if ext in MACRO_OFFICE_EXTS:
        return 'This Office file can contain macros. Open it only if you trust the sender.'
    if ext in ARCHIVE_EXTS:
        return 'This is an archive. Its content is not checked and may include programs.'
    return ''


def read_input_file(path: str, limit: int) -> tuple:
    """(transfer name, data) of a file chosen by the user, within `limit` bytes."""
    try:
        reject_links(path)
        info = os.stat(path)
    except ValueError:
        raise VaultError('Shortcuts are not accepted. Choose the original file.')
    except OSError as e:
        raise VaultError(f"Could not read the file. {e}")
    if not stat.S_ISREG(info.st_mode):
        raise VaultError('This is not a regular file.')
    if info.st_size == 0:
        raise VaultError('This file is empty.')
    if info.st_size > limit:
        raise VaultError(f"The file is {human_size(info.st_size)}. The limit is {human_size(limit)}.")
    try:
        data = read_limited(path, limit)
    except (OSError, ValueError) as e:
        raise VaultError(f"Could not read the file. {e}")
    name = transfer_name(os.path.basename(path))
    ensure_not_executable(name, data)
    return name, data


def save_received(name: str, data: bytes) -> tuple:
    """(path, False): saved in the received folder with the original name plus date and
    time, as in File Secure Suite and SonarLink ('INDIA_2026-11-28_15-30-00.pdf'). Every
    reception is a new file, even with the same content, so nothing is ever overwritten;
    ' (1)', ' (2)'… if two are saved in the same second."""
    ensure_private_directory(RECEIVED_DIR)
    stem, ext = os.path.splitext(transfer_name(name))
    path = unique_path(RECEIVED_DIR, f'{stem}_{timestamp()}{ext}')
    write_atomic(path, data)
    return path, False


# ---------------------------------------------------------------------------
# QR sets
# ---------------------------------------------------------------------------
#
# Readable QR   plain text only, in one QR, with no header: any phone camera reads it.
# QRVaultLink 2 part: one JSON header line, a newline, then a slice of the data:
#     {"q":2,"id":"<8 hex>","i":<part>,"t":<total>,"a":"N|A|R","h":"<16 hex>","e":"b45",
#      "k":"t|f","n":"<file name>","c":0|1}\n<Base45 slice>
#   a  N = not encrypted, A = FSS3 with a password (FSS2 up to QRVaultLink 2.1.6),
#      R = FSS2 for a public key (QRVaultLink 2.1.6 and earlier: recognised only)
#   h  the first 16 hex digits of SHA-256 of the whole reassembled data
#   e  b45 = every part carries its own slice of bytes in Base45 (RFC 9285), written in
#      the compact alphanumeric mode of the QR code (about 40 % more data per code than
#      Base64). Without "e" (QRVaultLink 2.0.0-2.0.2) the slices are one Base64 text.
#   k, n, c  only when not encrypted: text or file, its name, gzip compression.
#   For A the name, and whether it is a text or a file, are inside the
#   encrypted FSS3 container, exactly as File Secure Suite 3 writes it.
# QRVaultLink 1.0 parts ({"id","i","t","n","a","checksum","c"} + FSS1) are still read.

PROFILES = {
    # webcam: small QR codes (version 26 at most, 15 % error correction) that an
    # ordinary webcam can read from a screen or a sheet of paper.
    'webcam': {'title': 'Screen or webcam', 'chunk': 900, 'ecc': 'M', 'max_version': 26,
               'max_source': 8 * 1024, 'readable': 900, 'module': 7},
    # dense: QR codes up to version 40 (7 % correction), to read from the PNG files,
    # a scan or a sharp photo with the Decode QR menu. Up to 8 KB: beyond that, many
    # dense codes are impractical and the animated QR (video) is used instead.
    # Decode QR still reads larger dense sets made by QRVaultLink 2.0.3-2.0.5.
    'dense': {'title': 'Print or scan', 'chunk': 2700, 'ecc': 'L', 'max_version': 40,
              'max_source': 8 * 1024, 'readable': 2600, 'module': 6},
    # animated: one code on screen that changes several times a second (fountain code),
    # read with the Webcam menu. Medium-size codes, read quickly frame after frame.
    'animated': {'title': 'Animated', 'chunk': 600, 'ecc': 'M', 'max_version': 24,
                 'max_source': 100 * 1024, 'readable': 0, 'module': 8},
}
MAX_CREATE_SOURCE = max(p['max_source'] for p in PROFILES.values())   # 100 KB (animated)
ANIMATION_FPS = (3, 5, 8)            # frames per second offered; 5 is the default
ANIMATION_DEFAULT_FPS = 5
FOUNTAIN_OVERHEAD = 1.05             # frames needed ~ 5 % more than the pieces (estimate)
MAX_FOUNTAIN_BLOCKS = 400
MAX_FOUNTAIN_SEQ = 10_000_000
# 'chunk' is the number of data bytes per QR code (an even number, for Base45).
MAX_PARTS = 120                     # QRVaultLink 1.0 sets could reach about 110 parts
MAX_CHUNK_CHARS = 4400
MAX_BLOB_BYTES = 300 * 1024         # reassembled data
MAX_UNPACKED_BYTES = 256 * 1024     # after gzip: protects against "zip bombs"
ALG_TITLES = {'N': 'not encrypted', 'A': 'protected with a password', 'R': 'public key (RSA)'}
ALG_SUFFIX = {'N': 'plain', 'A': 'aes', 'R': 'rsa'}
ENCRYPTION_OVERHEAD = {'N': 0, 'A': FSS3_OVERHEAD}   # bytes added by the encryption (fixed)

B45_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
_B45_INDEX = {c: i for i, c in enumerate(B45_ALPHABET)}


def b45encode(data: bytes) -> str:
    """Base45, RFC 9285."""
    out = []
    for i in range(0, len(data) - 1, 2):
        n = data[i] * 256 + data[i + 1]
        n, c = divmod(n, 45)
        e, d = divmod(n, 45)
        out += (B45_ALPHABET[c], B45_ALPHABET[d], B45_ALPHABET[e])
    if len(data) % 2:
        d, c = divmod(data[-1], 45)
        out += (B45_ALPHABET[c], B45_ALPHABET[d])
    return ''.join(out)


def b45decode(text: str) -> bytes:
    try:
        values = [_B45_INDEX[ch] for ch in text]
    except KeyError:
        raise VaultError('The content is damaged.')
    if len(values) % 3 == 1:
        raise VaultError('The content is damaged.')
    out = bytearray()
    for i in range(0, len(values), 3):
        group = values[i:i + 3]
        if len(group) == 3:
            n = group[0] + group[1] * 45 + group[2] * 2025
            if n > 0xFFFF:
                raise VaultError('The content is damaged.')
            out += bytes((n >> 8, n & 0xFF))
        else:
            n = group[0] + group[1] * 45
            if n > 0xFF:
                raise VaultError('The content is damaged.')
            out.append(n)
    return bytes(out)


def _qr_ecc(letter: str):
    return QrCode.Ecc.MEDIUM if letter == 'M' else QrCode.Ecc.LOW


def qr_segments(text: str) -> list:
    """A part = header (byte mode) + Base45 body (alphanumeric mode, the compact one).
    Anything else (readable text) is encoded as usual."""
    head, sep, body = text.partition('\n')
    if sep and head.startswith('{') and body and QrSegment.is_alphanumeric(body):
        return [QrSegment.make_bytes((head + '\n').encode('utf-8')),
                QrSegment.make_alphanumeric(body)]
    return QrSegment.make_segments(text)


def fits_qr(text: str, profile: str) -> bool:
    p = PROFILES[profile]
    try:
        QrCode.encode_segments(qr_segments(text), _qr_ecc(p['ecc']), 1, p['max_version'],
                               boostecl=False)
        return True
    except ValueError:            # DataTooLongError
        return False


def readable_fits(text: str, profile: str) -> bool:
    return 0 < len(text.encode('utf-8')) <= PROFILES[profile]['readable']


def _make_parts(blob: bytes, chunk: int, alg: str, kind: str, name: str, compressed: bool) -> list:
    slices = [blob[i:i + chunk] for i in range(0, len(blob), chunk)] or [b'']
    if len(slices) > MAX_PARTS:
        raise VaultError(f"This content needs {len(slices)} QR codes. The limit is {MAX_PARTS}.")
    set_id = secrets.token_hex(4)
    digest = hashlib.sha256(blob).hexdigest()[:16]
    parts = []
    for i, s in enumerate(slices, start=1):
        header = {'q': 2, 'id': set_id, 'i': i, 't': len(slices), 'a': alg, 'h': digest, 'e': 'b45'}
        if alg == 'N':
            header.update({'k': kind, 'n': name, 'c': 1 if compressed else 0})
        parts.append(json.dumps(header, separators=(',', ':'), ensure_ascii=False) + '\n'
                     + b45encode(s))
    return parts


def build_parts(blob: bytes, alg: str, profile: str, kind: str = '', name: str = '',
                compressed: bool = False) -> list:
    """The text of every QR of a set. If a long file name makes the header too big
    for the profile's largest QR version, the slices are made a little smaller."""
    chunk = PROFILES[profile]['chunk']
    while True:
        parts = _make_parts(blob, chunk, alg, kind, name, compressed)
        if all(fits_qr(p, profile) for p in (parts[0], parts[-1])) or chunk <= 200:
            return parts
        chunk -= 100


def payload_size(kind: str, data: bytes, name: str, alg: str) -> int:
    """Bytes that will travel in the QR codes (after encryption or compression)."""
    if alg == 'N':
        packed = len(gzip.compress(data, compresslevel=6, mtime=0))
        return min(packed, len(data))
    extra = len(name.encode('utf-8')) + 1 if kind == 'file' else 0
    return len(data) + extra + ENCRYPTION_OVERHEAD[alg]


def parts_needed(size: int, profile: str) -> int:
    return max(1, -(-size // PROFILES[profile]['chunk']))


def prepare_content(kind: str, data: bytes, name: str, alg: str, profile: str,
                    password: str = '', password_kind: int = PASSWORD_FREE,
                    readable: bool = False) -> dict:
    """Checks and encryption before the QR codes are drawn.
    kind: 'text' (data = UTF-8 text) or 'file'. Returns {'parts', 'blob', 'alg', ...}."""
    limit = PROFILES[profile]['max_source']
    if not data:
        raise VaultError('The text or the file is empty.')
    if len(data) > limit:
        raise VaultError(f"The content is {human_size(len(data))}. The limit for this kind of QR code is {human_size(limit)}.")
    if private_key_unprotected(data):
        raise VaultError(UNPROTECTED_KEY_MESSAGE)
    if kind == 'file':
        ensure_not_executable(name, data)
    if alg == 'N':
        if kind == 'text' and readable:
            text = data.decode('utf-8')
            if not readable_fits(text, profile):
                raise VaultError(('This text is too long for one readable QR code. Turn off “Readable by any '
                                  'phone”.'))
            return {'parts': [text], 'blob': data, 'alg': 'N', 'readable': True}
        packed = gzip.compress(data, compresslevel=9, mtime=0)
        compressed = len(packed) < len(data)
        blob = packed if compressed else data
        return _finish_prepare(blob, 'N', profile, 't' if kind == 'text' else 'f',
                               name if kind == 'file' else '', compressed)
    if alg != 'A':
        raise VaultError('Unknown encryption.')
    if kind == 'text':
        blob = fss3_encrypt(data, CONTENT_TEXT, password, password_kind)
    else:
        blob = fss3_encrypt(fss3_file_plaintext(name, data), CONTENT_FILE, password, password_kind)
    return _finish_prepare(blob, alg, profile)


def _finish_prepare(blob: bytes, alg: str, profile: str, kind: str = '', name: str = '',
                    compressed: bool = False) -> dict:
    if profile == 'animated':
        encoder = FountainEncoder(blob, alg, kind, name, compressed)
        return {'parts': [], 'encoder': encoder, 'blob': blob, 'alg': alg, 'readable': False,
                'animated': True}
    return {'parts': build_parts(blob, alg, profile, kind, name, compressed), 'blob': blob,
            'alg': alg, 'readable': False}


# --- Fountain code for the animated QR ------------------------------------------------
#
# The data is cut into K pieces. Frame number s carries one piece (s < K: piece s,
# "systematic") or, after the first round, the XOR of a pseudo-random choice of
# pieces derived from the set id and s. The receiver collects any frames, in any
# order, and solves the pieces by elimination over GF(2): it needs only about K
# frames that are not redundant, so a blurred or missed frame costs nothing - the
# next one is as good. Frame header: {"q":2,"f":1,"id","i":<s>,"t":<K>,"L":<data
# length>,"a","h","e":"b45" (+ "k","n","c" when not encrypted)}.

def fountain_mask(set_id: str, seq: int, k: int) -> int:
    """Which pieces frame `seq` combines, as a bit mask (bit b = piece b)."""
    if seq < k:
        return 1 << seq
    digest = hashlib.shake_128(f'QVF|{set_id}|{seq}'.encode('ascii')).digest((k + 7) // 8)
    mask = int.from_bytes(digest, 'big') & ((1 << k) - 1)
    return mask or 1 << (seq % k)


class FountainEncoder:
    """Endless stream of animated-QR frames for one blob."""

    def __init__(self, blob: bytes, alg: str, kind: str = '', name: str = '',
                 compressed: bool = False):
        self.blob, self.alg = blob, alg
        self.set_id = secrets.token_hex(4)
        self._extra = {'k': kind, 'n': name, 'c': 1 if compressed else 0} if alg == 'N' else {}
        self.block = PROFILES['animated']['chunk']
        while True:                       # a long file name leaves less room for data
            self._cut()
            probe = self.frame_text(max(self.k, 1) * 50 + 999)
            if fits_qr(probe, 'animated') or self.block <= 100:
                break
            self.block -= 50

    def _cut(self):
        self.k = max(1, -(-len(self.blob) // self.block))
        if self.k > MAX_FOUNTAIN_BLOCKS:
            raise VaultError('The content is too large for an animated QR.')
        padded = self.blob + b'\x00' * (self.k * self.block - len(self.blob))
        self.pieces = np.frombuffer(padded, dtype=np.uint8).reshape(self.k, self.block)

    def frames_needed(self) -> int:
        return int(self.k * FOUNTAIN_OVERHEAD) + 2

    def frame_text(self, seq: int) -> str:
        mask = fountain_mask(self.set_id, seq, self.k)
        rows = [b for b in range(self.k) if mask >> b & 1]
        data = np.bitwise_xor.reduce(self.pieces[rows], axis=0) if len(rows) > 1 else self.pieces[rows[0]]
        header = {'q': 2, 'f': 1, 'id': self.set_id, 'i': seq, 't': self.k, 'L': len(self.blob),
                  'a': self.alg, 'h': hashlib.sha256(self.blob).hexdigest()[:16], 'e': 'b45',
                  **self._extra}
        return (json.dumps(header, separators=(',', ':'), ensure_ascii=False) + '\n'
                + b45encode(data.tobytes()))


def animation_frames(size: int) -> int:
    k = max(1, -(-size // PROFILES['animated']['chunk']))
    return int(k * FOUNTAIN_OVERHEAD) + 2


# --- Guided choice of the kind of QR codes -------------------------------------------

TOO_LARGE = 'too large'


def recommend_profile(kind: str, data: bytes, name: str, alg: str, readable: bool,
                      fps: int = ANIMATION_DEFAULT_FPS) -> dict:
    """For each kind of QR codes: available or not, why, how many codes (or seconds);
    and which one is recommended: up to 8 KB the webcam codes (dense also possible),
    above 8 KB and up to 100 KB only the animated QR. Limits are on the original size
    (encryption with a password adds only 75 bytes)."""
    size = len(data)
    result = {'size': size, 'options': {}, 'recommended': None}
    if not data:
        return result
    readable_ok = alg == 'N' and kind == 'text' and readable
    travel = len(data) if readable_ok else payload_size(kind, data, name, alg)
    for key in ('webcam', 'dense', 'animated'):
        p = PROFILES[key]
        if size > p['max_source']:
            result['options'][key] = {'ok': False, 'why': TOO_LARGE}
        elif readable_ok and key == 'animated':
            result['options'][key] = {'ok': False, 'why': 'not needed for a readable text'}
        elif readable_ok:
            fits = readable_fits(data.decode('utf-8', 'replace'), key)
            result['options'][key] = ({'ok': True, 'count': 1} if fits else
                                      {'ok': False, 'why': 'too long for one readable code'})
        elif key == 'animated':
            frames = animation_frames(travel)
            result['options'][key] = {'ok': True, 'count': frames,
                                      'seconds': max(1, round(frames / fps))}
        else:
            result['options'][key] = {'ok': True, 'count': parts_needed(travel, key)}
    for key in ('webcam', 'animated', 'dense'):
        if result['options'][key]['ok']:
            result['recommended'] = key
            break
    return result


def render_qr_image(text: str, ecc: str, module: int, caption: str = '', mask: int = -1) -> QImage:
    """A QR code as a white image with a quiet zone and an optional caption below.
    The picture is widened when needed so the caption is never cut off."""
    from PySide6.QtGui import QPainter, QColor, QFontMetrics
    # mask -1 = the best of the 8 masks (slower); animated frames use a fixed one for speed
    qr = QrCode.encode_segments(qr_segments(text), _qr_ecc(ecc), mask=mask, boostecl=False)
    size = qr.get_size()
    quiet = 4
    side = (size + 2 * quiet) * module
    caption_h = module * 6 if caption else 0
    font = QFont('Segoe UI')
    font.setPixelSize(max(12, int(module * 2.6)))
    text_w = QFontMetrics(font).horizontalAdvance(caption) + 4 * module if caption else 0
    width = max(side, text_w)
    left = (width - side) // 2
    matrix = np.zeros((size, size), dtype=bool)
    for y in range(size):
        for x in range(size):
            matrix[y, x] = qr.get_module(x, y)
    pixels = np.full((side + caption_h, width), 255, dtype=np.uint8)
    big = np.kron(matrix, np.ones((module, module), dtype=bool))
    top = quiet * module
    pixels[top:top + size * module, left + top:left + top + size * module][big] = 0
    image = QImage(pixels.data, width, side + caption_h, width, QImage.Format.Format_Grayscale8).copy()
    if caption:
        painter = QPainter(image)
        painter.setFont(font)
        painter.setPen(QColor(60, 60, 60))
        painter.drawText(0, side - module, width, caption_h + module,
                         int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter),
                         caption)
        painter.end()
    return image


def image_png_bytes(image: QImage) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    if not image.save(buffer, 'PNG'):
        raise VaultError('Could not create the PNG picture.')
    return bytes(buffer.data())


def qr_set_folder_name(name: str, alg: str) -> str:
    """name + suffix + timestamp, as in File Secure Suite and SonarLink."""
    return f'{file_stem(name)}_{ALG_SUFFIX[alg]}_{timestamp()}'


def save_qr_set(prepared: dict, name: str, profile: str, progress=None) -> dict:
    """Writes one PNG per QR in a new folder inside qrcodes/. Returns
    {'folder', 'files'}. The QR picture names are <name>_<suffix>_<timestamp>_NNofTT.png."""
    alg = prepared['alg']
    base = qr_set_folder_name(name, alg)
    ensure_private_directory(QR_DIR)
    folder = unique_path(QR_DIR, base)
    ensure_private_directory(folder)
    p = PROFILES[profile]
    parts = prepared['parts']
    total = len(parts)
    files = []
    label = transfer_name(name)
    for i, text in enumerate(parts, start=1):
        caption = f"{label}   {i}"
        if prepared.get('readable'):
            caption = f"{label}   1/1   readable text"
        image = render_qr_image(text, p['ecc'], p['module'], caption)
        path = os.path.join(folder, f'{os.path.basename(folder)}_{i:02d}of{total:02d}.png')
        write_atomic(path, image_png_bytes(image))
        files.append(path)
        if progress:
            progress(i, total)
    return {'folder': folder, 'files': files}


# ---------------------------------------------------------------------------
# Reading QR sets back
# ---------------------------------------------------------------------------

def _gunzip_limited(data: bytes) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(data, MAX_UNPACKED_BYTES + 1)
    except zlib.error:
        raise VaultError('The content is damaged.')
    if len(out) > MAX_UNPACKED_BYTES or d.unconsumed_tail:
        raise VaultError(f"The content exceeds the limit of {human_size(MAX_UNPACKED_BYTES)} when decompressed. Nothing was saved.")
    return out


def _parse_header(payload: str) -> Optional[dict]:
    if not payload.startswith('{') or '\n' not in payload:
        return None
    head, body = payload.split('\n', 1)
    try:
        meta = json.loads(head)
    except ValueError:
        return None
    if not isinstance(meta, dict) or not {'id', 'i', 't'} <= meta.keys():
        return None
    try:
        i, t = int(meta['i']), int(meta['t'])
    except (TypeError, ValueError):
        return None
    meta['_body'] = body.strip('\r\n\x00')     # Base45 may start or end with a space
    meta['_i'], meta['_t'] = i, t
    meta['_v'] = 2 if meta.get('q') == 2 else 1
    return meta


class Assembler:
    """Collects QR payloads (from pictures or a webcam) and rebuilds complete items.
    Parts already received are kept, so a set can be completed over several scans."""

    def __init__(self):
        self.fountains = {}   # id -> animated set being solved
        self.groups = {}      # id -> {'meta': first header, 'parts': {i: body}}
        self.items = []       # complete items, in the order they were completed
        self.done_ids = set()
        self.plain_seen = set()

    def add(self, payload: str) -> dict:
        """One decoded QR text. Returns an event: {'event': 'part'|'complete'|'text'|
        'duplicate'|'invalid', ...}."""
        meta = _parse_header(payload)
        if meta is None:
            text = payload.strip('\x00')
            if not text.strip():
                return {'event': 'invalid', 'reason': 'This QR code is empty.'}
            if text in self.plain_seen:
                return {'event': 'duplicate'}
            self.plain_seen.add(text)
            item = {'version': 0, 'alg': 'N', 'kind': 'text', 'name': '',
                    'data': text.encode('utf-8'), 'readable': True}
            self.items.append(item)
            return {'event': 'text', 'item': item}
        set_id = str(meta['id'])[:64]
        if meta.get('f') == 1:
            return self._add_fountain(set_id, meta)
        i, t = meta['_i'], meta['_t']
        if not (1 <= t <= MAX_PARTS and 1 <= i <= t) or len(meta['_body']) > MAX_CHUNK_CHARS:
            return {'event': 'invalid', 'reason': 'This QR code has invalid numbers.'}
        if set_id in self.done_ids:
            return {'event': 'duplicate', 'id': set_id}
        group = self.groups.setdefault(set_id, {'meta': meta, 'parts': {}})
        if int(group['meta']['_t']) != t:
            return {'event': 'invalid', 'reason': 'This part belongs to a different set.'}
        if i in group['parts']:
            return {'event': 'duplicate', 'id': set_id, **self.status(set_id)}
        group['parts'][i] = meta['_body']
        if len(group['parts']) < t:
            return {'event': 'part', 'id': set_id, **self.status(set_id)}
        try:
            item = self._finish(set_id)
        except VaultError as e:
            del self.groups[set_id]
            return {'event': 'invalid', 'id': set_id, 'reason': str(e)}
        del self.groups[set_id]
        self.done_ids.add(set_id)
        self.items.append(item)
        return {'event': 'complete', 'id': set_id, 'item': item}

    def _add_fountain(self, set_id: str, meta: dict) -> dict:
        seq, k = meta['_i'], meta['_t']
        try:
            length = int(meta.get('L', -1))
        except (TypeError, ValueError):
            length = -1
        if (not 1 <= k <= MAX_FOUNTAIN_BLOCKS or not 0 <= seq <= MAX_FOUNTAIN_SEQ
                or not 0 < length <= MAX_BLOB_BYTES or len(meta['_body']) > MAX_CHUNK_CHARS
                or meta.get('e') != 'b45'):
            return {'event': 'invalid', 'reason': 'This frame of the animated QR is not valid.'}
        if set_id in self.done_ids:
            return {'event': 'duplicate', 'id': set_id}
        try:
            data = b45decode(meta['_body'])
        except VaultError as e:
            return {'event': 'invalid', 'reason': str(e)}
        group = self.fountains.get(set_id)
        if group is None:
            block = len(data)
            if not 0 < block <= 3000 or -(-length // block) != k:
                return {'event': 'invalid', 'reason': 'This frame of the animated QR is not valid.'}
            group = self.fountains[set_id] = {'meta': meta, 'k': k, 'L': length, 'block': block,
                                              'pivots': {}, 'seen': set()}
        if (k != group['k'] or length != group['L'] or len(data) != group['block']
                or meta.get('h') != group['meta'].get('h') or meta.get('a') != group['meta'].get('a')):
            return {'event': 'invalid', 'reason': 'This frame belongs to a different animated QR.'}
        if seq in group['seen']:
            return {'event': 'duplicate', 'id': set_id, **self.status(set_id)}
        group['seen'].add(seq)
        mask = fountain_mask(set_id, seq, k)
        row = np.frombuffer(data, dtype=np.uint8).copy()
        pivots = group['pivots']
        while mask:
            top = mask.bit_length() - 1
            if top not in pivots:
                pivots[top] = (mask, row)
                break
            pmask, prow = pivots[top]
            mask ^= pmask
            row ^= prow
        if len(pivots) < k:
            return {'event': 'part', 'id': set_id, **self.status(set_id)}
        solved = {}
        for top in range(k):                      # every row's other bits are lower pieces
            pmask, prow = pivots[top]
            value = prow.copy()
            rest = pmask & ~(1 << top)
            while rest:
                b = rest.bit_length() - 1
                value ^= solved[b]
                rest &= ~(1 << b)
            solved[top] = value
        blob = b''.join(solved[b].tobytes() for b in range(k))[:length]
        del self.fountains[set_id]
        try:
            item = self._finish_v2(group['meta'], blob)
        except VaultError as e:
            return {'event': 'invalid', 'id': set_id, 'reason': str(e)}
        self.done_ids.add(set_id)
        self.items.append(item)
        return {'event': 'complete', 'id': set_id, 'item': item}

    def status(self, set_id: str) -> dict:
        fountain = self.fountains.get(set_id)
        if fountain:
            return {'have': len(fountain['pivots']), 'total': fountain['k'], 'missing': [],
                    'alg': str(fountain['meta'].get('a', '?')), 'fountain': True}
        group = self.groups.get(set_id)
        if not group:
            return {}
        t = group['meta']['_t']
        have = sorted(group['parts'])
        return {'have': len(have), 'total': t,
                'missing': [n for n in range(1, t + 1) if n not in group['parts']],
                'alg': str(group['meta'].get('a', '?'))}

    def incomplete(self) -> list:
        return [{'id': k, **self.status(k)} for k in list(self.fountains) + list(self.groups)]

    def _finish(self, set_id: str) -> dict:
        group = self.groups[set_id]
        meta, parts = group['meta'], group['parts']
        joined = ''.join(parts[n] for n in range(1, meta['_t'] + 1))
        if len(joined) > MAX_BLOB_BYTES * 3 // 2 + 4:
            raise VaultError('The data is too large.')
        if meta.get('e') == 'b45':
            blob = b''.join(b45decode(parts[n]) for n in range(1, meta['_t'] + 1))
        else:
            try:
                blob = base64.b64decode(joined, validate=True)
            except (ValueError, TypeError):
                raise VaultError('The content is damaged.')
        if meta['_v'] == 2:
            return self._finish_v2(meta, blob)
        return self._finish_v1(meta, blob)

    @staticmethod
    def _finish_v2(meta: dict, blob: bytes) -> dict:
        if hashlib.sha256(blob).hexdigest()[:16] != str(meta.get('h', '')):
            raise VaultError('The integrity check failed. The content is damaged.')
        alg = meta.get('a')
        if alg == 'R':
            raise VaultError(KEYS_MESSAGE)
        if alg == 'A':
            encrypted_kind(blob)
            return {'version': 2, 'alg': alg, 'kind': 'encrypted', 'name': '', 'data': blob,
                    'readable': False}
        if alg != 'N':
            raise VaultError('Unknown QR content.')
        data = _gunzip_limited(blob) if meta.get('c') == 1 else blob
        kind = 'file' if meta.get('k') == 'f' else 'text'
        name = transfer_name(str(meta.get('n', ''))) if kind == 'file' else ''
        return {'version': 2, 'alg': 'N', 'kind': kind, 'name': name, 'data': data,
                'readable': False}

    @staticmethod
    def _finish_v1(meta: dict, blob: bytes) -> dict:
        data = _gunzip_limited(blob) if meta.get('c', 1) == 1 else blob
        if meta.get('checksum') and hashlib.sha256(data).hexdigest() != meta['checksum']:
            raise VaultError('The integrity check failed. The content is damaged.')
        raw = str(meta.get('n', 'file'))
        alg = str(meta.get('a', 'NONE')).upper()
        if raw.lower().endswith(('.aes', '.rsa')):
            raw = raw[:-4]                               # message.txt__ab12cd34_12345.aes
        raw = re.sub(r'__[0-9a-f]{8}_\d+', '', raw)      # QRVaultLink 1.0 unique suffix
        name = transfer_name(raw)
        if alg == 'RSA' or (alg == 'AES' and data.startswith(b'FSS1')
                            and fss1_algorithm(data) == 2):
            raise VaultError(FSS1_RSA_MESSAGE)
        if alg == 'AES':
            return {'version': 1, 'alg': 'A', 'kind': 'encrypted',
                    'name': name, 'data': data, 'readable': False}
        return {'version': 1, 'alg': 'N', 'kind': 'file', 'name': name, 'data': data,
                'readable': False}


def decrypt_item(item: dict, password: str = '') -> dict:
    """An encrypted item opened with the password: {'kind': 'text'|'file', 'name', 'data'}."""
    if item['version'] == 1:
        data = fss1_decrypt(item['data'], password=password)
        name = item['name']
        if name.lower().startswith('message') and name.lower().endswith('.txt'):
            try:
                return {'kind': 'text', 'name': '', 'data': data, 'text': data.decode('utf-8')}
            except UnicodeDecodeError:
                pass
        return {'kind': 'file', 'name': name, 'data': data}
    content_type, plaintext = fss3_decrypt(item['data'], password)
    if content_type == CONTENT_TEXT:
        return {'kind': 'text', 'name': '', 'data': plaintext}
    parts = plaintext.split(b'\x00', 1)
    if len(parts) != 2 or not 0 < len(parts[0]) <= 255:
        raise VaultError('The decrypted file has no valid name.')
    return {'kind': 'file', 'name': transfer_name(parts[0].decode('utf-8', errors='replace')),
            'data': parts[1]}


def item_algorithm_needed(item: dict) -> int:
    """0 = nothing, 1 = password."""
    return 1 if item['kind'] == 'encrypted' else 0


# ---------------------------------------------------------------------------
# Finding QR codes in pictures
# ---------------------------------------------------------------------------

MAX_PICTURE_BYTES = 60 * 1024 * 1024
PICTURE_EXTS = ('.png', '.jpg', '.jpeg', '.bmp', '.webp', '.tif', '.tiff', '.gif')


def readers_available() -> list:
    names = []
    if zxingcpp is not None:
        names.append('zxing-cpp')
    if cv2 is not None:
        names.append('OpenCV')
    return names


def _load_gray(path: str):
    """Greyscale picture as a numpy array. Read through Python so names with accents
    work on Windows (cv2.imread does not handle them)."""
    try:
        raw = read_limited(path, MAX_PICTURE_BYTES)
    except ValueError:
        raise VaultError(f"The picture exceeds the limit of {human_size(MAX_PICTURE_BYTES)} or is not a regular file.")
    except OSError as e:
        raise VaultError(f"Could not read the file. {e}")
    image = QImage.fromData(raw)
    if image.isNull():
        raise VaultError('This file cannot be opened as a picture.')
    image = image.convertToFormat(QImage.Format.Format_Grayscale8)
    w, h, bpl = image.width(), image.height(), image.bytesPerLine()
    arr = np.frombuffer(image.constBits(), dtype=np.uint8, count=bpl * h).reshape(h, bpl)[:, :w]
    return arr.copy()


def _payload_from_bytes(raw: bytes, text: str) -> str:
    try:
        return raw.decode('utf-8')
    except (UnicodeDecodeError, AttributeError):
        return text


def _zxing_read(gray) -> list:
    out = []
    try:
        results = zxingcpp.read_barcodes(gray, formats=zxingcpp.BarcodeFormat.QRCode,
                                         try_rotate=True, try_downscale=True)
    except Exception:
        return out
    for r in results:
        if getattr(r, 'valid', True):
            out.append(_payload_from_bytes(bytes(getattr(r, 'bytes', b'') or b''), r.text))
    return out


def _opencv_detectors() -> list:
    """The ArUco-based detector (OpenCV 4.8+) reads large dense codes that the classic
    one misses; the classic one is kept as a second try."""
    detectors = []
    if hasattr(cv2, 'QRCodeDetectorAruco'):
        try:
            detectors.append(cv2.QRCodeDetectorAruco())
        except Exception:
            pass
    detectors.append(cv2.QRCodeDetector())
    return detectors


def _opencv_read(gray) -> list:
    out = []
    for detector in _opencv_detectors():
        try:
            ok, texts, _points, _ = detector.detectAndDecodeMulti(gray)
            if ok:
                out.extend(t for t in texts if t)
            if not out:
                text, _points, _ = detector.detectAndDecode(gray)
                if text:
                    out.append(text)
        except Exception:
            pass
        if out:
            break
    return out


def _variants(gray):
    """The original first, then versions that help with photos, scans and tiny codes."""
    yield gray
    h, w = gray.shape
    if cv2 is None:
        if max(h, w) < 1200:
            yield np.kron(gray, np.ones((2, 2), dtype=np.uint8))
        yield np.where(gray > int(gray.mean()), 255, 0).astype(np.uint8)
        return
    if max(h, w) > 2600:
        scale = 2000 / max(h, w)
        yield cv2.resize(gray, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    if max(h, w) < 1600:
        yield cv2.resize(gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)
    blurred = cv2.GaussianBlur(gray, (3, 3), 0)
    yield cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]
    yield cv2.adaptiveThreshold(blurred, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                                cv2.THRESH_BINARY, 51, 10)
    sharp = cv2.addWeighted(gray, 1.8, cv2.GaussianBlur(gray, (0, 0), 3), -0.8, 0)
    yield sharp


def decode_frame(gray, thorough: bool = False) -> list:
    """QR texts found in one greyscale frame. `thorough` also tries the variants."""
    found = []
    candidates = _variants(gray) if thorough else iter([gray])
    for variant in candidates:
        if zxingcpp is not None:
            found.extend(_zxing_read(variant))
        if (not found or thorough) and cv2 is not None:
            found.extend(_opencv_read(variant))
        if found:
            break
    unique = []
    for text in found:
        if text not in unique:
            unique.append(text)
    return unique


def decode_picture(path: str) -> list:
    """Every QR text found in a picture file (dense codes included)."""
    if not readers_available():
        raise VaultError('No QR reader is installed. Install it with:  pip install zxing-cpp')
    gray = _load_gray(path)
    return decode_frame(gray, thorough=True)


def pictures_in_folder(folder: str) -> list:
    try:
        names = sorted(os.listdir(folder))
    except OSError as e:
        raise VaultError(f"Could not read the folder. {e}")
    return [os.path.join(folder, n) for n in names
            if n.lower().endswith(PICTURE_EXTS) and os.path.isfile(os.path.join(folder, n))]


# ---------------------------------------------------------------------------
# Animated QR as a video file, and reading QR codes from videos
# ---------------------------------------------------------------------------
#
# The animation is saved as an MP4 (MPEG-4 video, plays on any computer or phone):
# one QR frame per video frame, 5 frames per second, about 60 % more frames than the
# pieces, so frames lost when the video is shown and filmed again do not matter.
# Decode QR reads such a video, or a video of the animation filmed with a phone.

ANIMATION_VIDEO_FPS = 5
ANIMATION_VIDEO_MODULE = 5          # pixels per QR module (about 560 x 560 video)
VIDEO_EXTS = ('.mp4', '.m4v', '.mov', '.avi', '.mkv', '.webm', '.3gp', '.wmv')
MAX_VIDEO_FRAMES = 30_000           # about 16 minutes at 30 frames per second


def video_available() -> Optional[str]:
    if cv2 is None:
        return 'Videos need OpenCV. Install it with:  pip install opencv-python'
    return None


def animation_video_frames(k: int) -> int:
    # 60 % more frames than pieces: filming the video with a phone can lose many frames
    return int(k * 1.6) + 5


def _gray_frame(image: QImage, side: int):
    """QR image centred on a white square canvas of `side` pixels (all frames same size)."""
    image = image.convertToFormat(QImage.Format.Format_Grayscale8)
    w, h, bpl = image.width(), image.height(), image.bytesPerLine()
    arr = np.frombuffer(image.constBits(), dtype=np.uint8, count=bpl * h).reshape(h, bpl)[:, :w]
    canvas = np.full((side, side), 255, dtype=np.uint8)
    top, left = (side - h) // 2, (side - w) // 2
    canvas[top:top + h, left:left + w] = arr
    return canvas


def write_animation_video(encoder, path: str, progress=None) -> int:
    """Writes the animated QR as an MP4 video. Returns the number of frames."""
    problem = video_available()
    if problem:
        raise VaultError(problem)
    total = animation_video_frames(encoder.k)
    mask = 2                                          # fixed mask: faster, as on screen
    module = ANIMATION_VIDEO_MODULE
    first = render_qr_image(encoder.frame_text(0), PROFILES['animated']['ecc'], module, '', mask)
    last = render_qr_image(encoder.frame_text(total - 1), PROFILES['animated']['ecc'], module, '', mask)
    side = max(first.width(), first.height(), last.width(), last.height())
    side += side % 2                                  # video sizes must be even
    path = os.path.abspath(path)
    reject_links(path)
    directory = os.path.dirname(path)
    ensure_private_directory(directory)
    fourcc = cv2.VideoWriter_fourcc(*'mp4v')
    candidate = os.path.join(directory, '.qv-' + secrets.token_hex(16) + '.mp4')
    writer = cv2.VideoWriter(candidate, fourcc, ANIMATION_VIDEO_FPS, (side, side))
    if not writer.isOpened():                         # e.g. a folder name OpenCV cannot handle
        fd, candidate = tempfile.mkstemp(suffix='.mp4', prefix='qv-')
        os.close(fd)
        writer = cv2.VideoWriter(candidate, fourcc, ANIMATION_VIDEO_FPS, (side, side))
    try:
        if not writer.isOpened():
            raise VaultError(('The video cannot be created because the MP4 encoder is missing on this '
                              'computer.'))
        for seq in range(total):
            image = render_qr_image(encoder.frame_text(seq), PROFILES['animated']['ecc'],
                                    module, '', mask)
            writer.write(cv2.cvtColor(_gray_frame(image, side), cv2.COLOR_GRAY2BGR))
            if progress:
                progress(seq + 1, total)
        writer.release()
        if not os.path.exists(candidate) or os.path.getsize(candidate) == 0:
            raise VaultError('The video could not be created.')
        reject_links(path)
        shutil.move(candidate, path)
        candidate = None
        try:
            protect_path(path)
        except OSError:
            pass
    finally:
        writer.release()
        if candidate:
            try:
                os.unlink(candidate)
            except OSError:
                pass
    return total


def open_video(path: str) -> tuple:
    """(capture, temporary copy or None). A copy with a plain name is used only if
    OpenCV cannot open the original path (accented folder names on Windows)."""
    problem = video_available()
    if problem:
        raise VaultError(problem)
    try:
        reject_links(path)
        info = os.stat(path)
    except ValueError:
        raise VaultError('Shortcuts are not accepted. Choose the original video.')
    except OSError as e:
        raise VaultError(f"Could not read the file. {e}")
    if not stat.S_ISREG(info.st_mode):
        raise VaultError('This is not a regular file.')
    cap = cv2.VideoCapture(path)
    temp = None
    if not cap.isOpened():
        cap.release()
        fd, temp = tempfile.mkstemp(suffix=os.path.splitext(path)[1] or '.mp4', prefix='qv-')
        os.close(fd)
        shutil.copyfile(path, temp)
        cap = cv2.VideoCapture(temp)
    if not cap.isOpened():
        cap.release()
        if temp:
            os.unlink(temp)
        raise VaultError(('This video cannot be opened. The format is not supported or the file is '
                          'damaged.'))
    return cap, temp


# ---------------------------------------------------------------------------
# PNG steganography (a message or small file hidden inside a picture)
# ---------------------------------------------------------------------------
#
# The secret is always encrypted first as an FSS3 container (password, the same
# format File Secure Suite 3 writes), then its bits are written into the least
# significant bit of the red, green and blue values of the picture, spread over the
# whole image. The picture looks unchanged. The result is always saved as PNG (a
# lossless format): JPEG, resizing, editing, or sending it as a "photo" through a
# messaging app or social network destroys the hidden data - send it as a file.
# A small header (magic, length, SHA-256 of the encrypted data) lets the reader
# find it and check it. The alpha channel is never touched.

STEGO_MAGIC = b'QVP1'
SEND_AS_DOCUMENT = ('⚠ Send the picture as a document, not as a photo. Apps compress photos and the '
                    'hidden content is lost.')
STEGO_VERSION = 1
STEGO_HEADER = struct.Struct('>4sBBI32s')   # magic, version, flags, payload length, SHA-256
STEGO_HEADER_BITS = STEGO_HEADER.size * 8   # 336
MAX_SECRET_BYTES = 2 * 1024 * 1024          # file to hide
MAX_MESSAGE_CHARS = 100_000                 # typed message
MAX_COVER_PIXELS = 40_000_000
MAX_COVER_FILE = 80 * 1024 * 1024


def _picture_channels(image: QImage):
    """(numpy array h x w x channels, format, alpha?) in a fixed 8-bit format, so the
    same values are found again after saving and reloading the PNG."""
    alpha = image.hasAlphaChannel()
    fmt = QImage.Format.Format_RGBA8888 if alpha else QImage.Format.Format_RGB888
    image = image.convertToFormat(fmt)
    w, h, bpl = image.width(), image.height(), image.bytesPerLine()
    ch = 4 if alpha else 3
    arr = np.frombuffer(image.constBits(), dtype=np.uint8, count=bpl * h).reshape(h, bpl)
    return arr[:, :w * ch].reshape(h, w, ch).copy(), fmt, alpha


def _load_picture(path: str) -> QImage:
    try:
        reject_links(path)
        info = os.stat(path)
    except ValueError:
        raise VaultError('Shortcuts are not accepted. Choose the original picture.')
    except OSError as e:
        raise VaultError(f"Could not read the file. {e}")
    if not stat.S_ISREG(info.st_mode):
        raise VaultError('This is not a regular file.')
    if info.st_size > MAX_COVER_FILE:
        raise VaultError(f"The picture is too large. The limit is {human_size(MAX_COVER_FILE)}.")
    try:
        raw = read_limited(path, MAX_COVER_FILE)
    except (OSError, ValueError) as e:
        raise VaultError(f"Could not read the file. {e}")
    image = QImage.fromData(raw)
    if image.isNull():
        raise VaultError('This file cannot be opened as a picture. Use PNG, JPG or BMP.')
    if image.width() * image.height() > MAX_COVER_PIXELS:
        raise VaultError('The picture is too large. The limit is 40 megapixels.')
    return image


def picture_capacity(path: str) -> int:
    """Bytes of encrypted data a cover picture can carry."""
    image = _load_picture(path)
    bits = image.width() * image.height() * 3
    return max(0, (bits - STEGO_HEADER_BITS) // 8)


def hide_in_picture(cover_path: str, blob: bytes) -> bytes:
    """PNG bytes of the cover picture carrying `blob`."""
    image = _load_picture(cover_path)
    arr, fmt, alpha = _picture_channels(image)
    rgb = arr[:, :, :3].reshape(-1).copy()
    total = rgb.size
    payload_bits = len(blob) * 8
    if payload_bits > total - STEGO_HEADER_BITS:
        raise VaultError((f"The picture is too small. It can hold about {human_size(max(0, (total - STEGO_HEADER_BITS) // 8))} and the content needs {human_size(len(blob))}. "
                          'Choose a larger picture.'))
    header = STEGO_HEADER.pack(STEGO_MAGIC, STEGO_VERSION, 0, len(blob), hashlib.sha256(blob).digest())
    hdr_bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))
    rgb[:STEGO_HEADER_BITS] = (rgb[:STEGO_HEADER_BITS] & 0xFE) | hdr_bits
    body_bits = np.unpackbits(np.frombuffer(blob, dtype=np.uint8))
    step = (total - STEGO_HEADER_BITS) // payload_bits          # spread over the whole picture
    idx = STEGO_HEADER_BITS + np.arange(payload_bits) * step
    rgb[idx] = (rgb[idx] & 0xFE) | body_bits
    arr[:, :, :3] = rgb.reshape(arr.shape[0], arr.shape[1], 3)
    h, w, ch = arr.shape
    data = np.ascontiguousarray(arr)
    out = QImage(data.data, w, h, w * ch, fmt).copy()
    png = image_png_bytes(out)
    # Check at once that the saved PNG gives the secret back unchanged.
    check = QImage.fromData(png)
    if reveal_from_image(check) != blob:
        raise VaultError('This picture is not suitable. Choose another one.')
    return png


def reveal_from_image(image: QImage) -> bytes:
    arr, _fmt, _alpha = _picture_channels(image)
    rgb = arr[:, :, :3].reshape(-1)
    total = rgb.size
    if total < STEGO_HEADER_BITS + 8:
        raise VaultError('No hidden content was found in this picture.')
    hdr_bits = (rgb[:STEGO_HEADER_BITS] & 1).astype(np.uint8)
    magic, version, _flags, payload_len, sha = STEGO_HEADER.unpack(np.packbits(hdr_bits).tobytes())
    if magic != STEGO_MAGIC or version != STEGO_VERSION:
        raise VaultError(('No hidden content was found in this picture. If you expected it, ask for the '
                          'original file sent as a document. Conversion, resizing and editing remove the '
                          'hidden content.'))
    payload_bits = payload_len * 8
    if not 0 < payload_len <= MAX_SECRET_BYTES + 4096 or payload_bits > total - STEGO_HEADER_BITS:
        raise VaultError('The hidden content is damaged or incomplete. Nothing was saved.')
    step = (total - STEGO_HEADER_BITS) // payload_bits
    idx = STEGO_HEADER_BITS + np.arange(payload_bits) * step
    blob = np.packbits((rgb[idx] & 1).astype(np.uint8)).tobytes()[:payload_len]
    if hashlib.sha256(blob).digest() != sha:
        raise VaultError(('The integrity check failed. The picture may have been converted, resized or '
                          'edited. Nothing was saved.'))
    return blob


def reveal_from_picture(path: str) -> bytes:
    return reveal_from_image(_load_picture(path))


# ===========================================================================
# Graphical interface
# ===========================================================================

CLIPBOARD_CLEAR_MS = 15_000
_clipboard_timer = None
_clipboard_expected = ''


def _clear_clipboard_if_unchanged():
    clipboard = QGuiApplication.clipboard()
    if _clipboard_expected and clipboard.text() == _clipboard_expected:
        clipboard.clear()


def copy_sensitive(text: str):
    """Copy decrypted text; the clipboard is emptied after 15 seconds if it still
    holds exactly that text (as in File Secure Suite)."""
    global _clipboard_timer, _clipboard_expected
    QGuiApplication.clipboard().setText(text)
    _clipboard_expected = text
    if _clipboard_timer is None:
        _clipboard_timer = QTimer()
        _clipboard_timer.setSingleShot(True)
        _clipboard_timer.timeout.connect(_clear_clipboard_if_unchanged)
    _clipboard_timer.start(CLIPBOARD_CLEAR_MS)


def _flash_button_text(button: QPushButton, temporary_text: str, delay_ms: int = 2000):
    original_text = button.text()
    button.setText(temporary_text)
    QTimer.singleShot(delay_ms, lambda: button.setText(original_text)
                      if button.text() == temporary_text else None)


_MARKUP = re.compile(r'<(b|i|u|br|a)\b', re.IGNORECASE)


def _label(text: str, name: str = 'fieldNote', state: str = '') -> QLabel:
    label = QLabel(text)
    # Formatting only for the program's own fixed texts written with <b>, <i>...:
    # every other label shows its text as it is, so a name or a text that comes
    # from a QR code, a sound transmission or a pasted text can never be shown
    # as formatted HTML (fake warnings, pictures).
    label.setTextFormat(Qt.TextFormat.RichText if _MARKUP.search(text)
                        else Qt.TextFormat.PlainText)
    label.setObjectName(name)
    label.setWordWrap(True)
    if state:
        label.setProperty('state', state)
    return label


def _set_state(widget: QWidget, state: str):
    widget.setProperty('state', state)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def _card() -> tuple:
    card = QFrame()
    card.setObjectName('card')
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 12, 16, 12)
    lay.setSpacing(6)
    return card, lay


def _toggle_group(owner: QWidget, layout, options, vertical: bool = False) -> tuple:
    """Exclusive check buttons. Returns (group, {key: button})."""
    group = QButtonGroup(owner)
    buttons = {}
    row = layout if vertical else QHBoxLayout()
    for key, text in options:
        b = QPushButton(text)
        b.setObjectName('checkToggle')
        b.setCheckable(True)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        group.addButton(b)
        buttons[key] = b
        row.addWidget(b)
    if not vertical:
        layout.addLayout(row)
    return group, buttons


def _right_row(*widgets) -> QHBoxLayout:
    row = QHBoxLayout()
    row.addStretch(1)
    for w in widgets:
        row.addWidget(w)
    return row


UNRECOVERABLE_WARNING = '⚠ If you lose the password, the content cannot be recovered.'


def collapsible_note(text: str, title: str = 'How it works') -> QWidget:
    """A short 'How it works' link that opens a longer explanation (as in File Secure Suite 3)."""
    wrap = QWidget()
    wrap.setObjectName('transparentRow')
    layout = QVBoxLayout(wrap)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(4)
    toggle = QToolButton()
    toggle.setObjectName('linkButton')
    toggle.setCheckable(True)
    toggle.setCursor(Qt.CursorShape.PointingHandCursor)
    toggle.setText(f'ⓘ {title} ▸')
    label = _label(text)
    label.setVisible(False)
    toggle.toggled.connect(lambda on: (label.setVisible(on),
                                       toggle.setText(f"ⓘ {title} {'▾' if on else '▸'}")))
    layout.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
    layout.addWidget(label)
    return wrap


class StatusStrip(QFrame):
    """Result box: success or error, hidden until something happens."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('statusStrip')
        self.setVisible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        self.title_label = QLabel('')
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setObjectName('statusTitle')
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        self.detail_label = QLabel('')
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setObjectName('statusDetail')
        self.detail_label.setWordWrap(True)
        self.detail_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.detail_label)

    def show_success(self, title: str, detail: str = ''):
        self._show('success', title, detail)

    def show_error(self, title: str, detail: str):
        self._show('error', title, detail)

    def show_info(self, title: str, detail: str = ''):
        self._show('', title, detail)

    def _show(self, state: str, title: str, detail: str):
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self.detail_label.setVisible(bool(detail))
        self.setVisible(True)
        _set_state(self, state)

    def clear(self):
        self.title_label.clear()
        self.detail_label.clear()
        self.setVisible(False)
        _set_state(self, '')


class PasswordField(QWidget):
    """A password line edit with a Show/Hide toggle (as in File Secure Suite)."""

    def __init__(self, placeholder: str = '', parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText(placeholder)
        self.toggle = QToolButton()
        self.toggle.setText('Show')
        self.toggle.setCheckable(True)
        self.toggle.toggled.connect(self._on_toggle)
        self.clear_button = QToolButton()
        self.clear_button.setText('Clear')
        self.clear_button.clicked.connect(self.clear)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.toggle)
        layout.addWidget(self.clear_button)

    def _on_toggle(self, checked: bool):
        self.edit.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
        self.toggle.setText('Hide' if checked else 'Show')

    def text(self) -> str:
        return self.edit.text()

    def clear(self):
        self.edit.clear()
        self.toggle.setChecked(False)


def dropped_local_paths(event) -> list:
    """Local file or folder paths carried by a drag-and-drop event."""
    mime = event.mimeData()
    if not mime.hasUrls():
        return []
    return [u.toLocalFile() for u in mime.urls() if u.isLocalFile() and u.toLocalFile()]


class FilePickRow(QWidget):
    """Read-only path + Choose… button (+ Clear). A file can also be dragged onto it."""

    def __init__(self, caption: str, file_filter: str, start_dir: str = '', parent=None):
        super().__init__(parent)
        self._caption, self._filter, self._start = caption, file_filter, start_dir
        self.setAcceptDrops(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.path_edit = QLineEdit()
        self.path_edit.setReadOnly(True)
        self.path_edit.setAcceptDrops(False)          # the row handles the drop
        self.path_edit.setPlaceholderText('Drag a file here or press Choose')
        self.button = QPushButton('Choose…')
        self.button.clicked.connect(self._choose)
        self.clear_button = QPushButton('Clear')
        self.clear_button.clicked.connect(self.clear)
        line = QHBoxLayout()
        line.setSpacing(6)
        line.addWidget(self.path_edit, 1)
        line.addWidget(self.clear_button)
        line.addWidget(self.button)
        layout.addLayout(line)
        self.changed = None      # optional callback

    def _choose(self):
        path, _ = QFileDialog.getOpenFileName(self, self._caption, self._start or APP_DIR, self._filter)
        if path:
            self.set_path(path)

    def set_path(self, path: str):
        self.path_edit.setText(path)
        if self.changed:
            self.changed()

    def dragEnterEvent(self, event):
        paths = dropped_local_paths(event)
        if len(paths) == 1 and os.path.isfile(paths[0]):
            event.acceptProposedAction()
            _set_state(self.path_edit, 'drop')
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        _set_state(self.path_edit, '')
        super().dragLeaveEvent(event)

    def dropEvent(self, event):
        _set_state(self.path_edit, '')
        paths = dropped_local_paths(event)
        if len(paths) == 1 and os.path.isfile(paths[0]):
            event.acceptProposedAction()
            self.set_path(paths[0])

    def path(self) -> str:
        return self.path_edit.text()

    def clear(self):
        self.path_edit.clear()
        if self.changed:
            self.changed()


class TextDropEdit(QPlainTextEdit):
    """Text box that hands files dragged or pasted onto it to `on_files(paths)`, instead of
    writing their address in the text. Texts and web links are inserted as usual."""

    def __init__(self, on_files, on_pasted=None, parent=None):
        super().__init__(parent)
        self._on_files = on_files
        self._on_pasted = on_pasted      # optional: called after a text is pasted or dropped
        self._placeholder = ''

    @staticmethod
    def _files(mime) -> list:
        return [u.toLocalFile() for u in mime.urls() if u.isLocalFile()] if mime.hasUrls() else []

    def _mark(self, on: bool):
        if on and self.property('state') != 'drop':
            self._placeholder = self.placeholderText()
            self.setPlaceholderText('Drop the file here')
            _set_state(self, 'drop')
        elif not on and self.property('state') == 'drop':
            self.setPlaceholderText(self._placeholder)
            _set_state(self, '')

    def dragEnterEvent(self, event):
        if self._files(event.mimeData()):
            event.acceptProposedAction()
            self._mark(True)
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event):
        if self._files(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dragLeaveEvent(self, event):
        self._mark(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event):
        self._mark(False)
        paths = self._files(event.mimeData())
        if paths:
            event.acceptProposedAction()
            self._on_files(paths)
        else:
            super().dropEvent(event)

    def insertFromMimeData(self, source):
        paths = self._files(source)
        if paths:
            self._on_files(paths)
        else:
            if self._on_pasted and self.textCursor().atEnd() and self.toPlainText()[-1:] not in ('', '\n'):
                self.insertPlainText('\n')      # QR texts of a set pasted one after the other
            super().insertFromMimeData(source)
            if self._on_pasted:
                self._on_pasted()


def single_file(paths: list) -> str:
    """The one file dropped on a text box, or a clear reason why it cannot be used."""
    if len(paths) != 1:
        raise VaultError('Add one file at a time.')
    if not os.path.isfile(paths[0]):
        raise VaultError('Folders are not accepted. Choose one file.')
    return paths[0]


def add_clear_all(root: QVBoxLayout, action, what: str) -> QPushButton:
    """The 'Clear all' button at the end of a page and, below it, what it clears (as in File
    Secure Suite 3): both on the right."""
    button = QPushButton('Clear all')
    button.clicked.connect(action)
    root.addLayout(_right_row(button))
    note = _label(f'Clears {what} on this page. Saved files are not deleted.')
    note.setAlignment(Qt.AlignmentFlag.AlignRight)
    root.addWidget(note)
    button.note = note
    return button


class DropZone(QLabel):
    """Dashed area that receives files and folders dragged from the file manager."""

    def __init__(self, text: str, on_drop, parent=None):
        super().__init__(text, parent)
        self.setObjectName('dropZone')
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setWordWrap(True)
        self.setMinimumHeight(70)
        self.setAcceptDrops(True)
        self._on_drop = on_drop

    def dragEnterEvent(self, event):
        if dropped_local_paths(event):
            event.acceptProposedAction()
            _set_state(self, 'active')
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        _set_state(self, '')
        super().dragLeaveEvent(event)

    def dropEvent(self, event):
        _set_state(self, '')
        paths = dropped_local_paths(event)
        if paths:
            event.acceptProposedAction()
            self._on_drop(paths)


CLIPBOARD_CLEAR_SECONDS = 15


class PasswordChooser(QWidget):
    """Password for encryption and for new private keys. Three options: the
    user's own password (preselected), random characters, or a passphrase,
    both generated by the engine and regenerable. The strength is shown but
    never blocks: the only hard rule is 12-128 characters."""

    changed = Signal()

    OWN, CHARACTERS, PASSPHRASE = 'own', 'characters', 'passphrase'

    def __init__(self, placeholder: str = 'Password', confirm: bool = False, parent=None):
        super().__init__(parent)
        self._generated = ''
        self._clipboard_value: Optional[str] = None
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        options = QHBoxLayout()
        options.setSpacing(6)
        self.option_group = QButtonGroup(self)
        self.option_group.setExclusive(True)
        self.option_buttons = {}
        for key, label in ((self.OWN, 'My password'), (self.CHARACTERS, 'Random characters'),
                           (self.PASSPHRASE, 'Passphrase')):
            button = QPushButton(label)
            button.setObjectName('checkToggle')
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.option_group.addButton(button)
            self.option_buttons[key] = button
            options.addWidget(button)
        options.addStretch(1)
        layout.addLayout(options)
        self.option_note = QLabel('')
        self.option_note.setTextFormat(Qt.TextFormat.PlainText)
        self.option_note.setObjectName('fieldNote')
        self.option_note.setWordWrap(True)
        layout.addWidget(self.option_note)

        self.field = PasswordField(placeholder)
        layout.addWidget(self.field)
        self.edit = self.field.edit
        self.strength_bar = QProgressBar()
        self.strength_bar.setObjectName('strengthBar')
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setFixedHeight(6)
        self.strength_bar.setVisible(False)
        layout.addWidget(self.strength_bar)

        generated_row = QHBoxLayout()
        generated_row.setContentsMargins(0, 0, 0, 0)
        self.setObjectName('transparentRow')
        generated_row.addStretch(1)
        self.regenerate_button = QPushButton('Generate another')
        self.regenerate_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.regenerate_button.clicked.connect(self._generate)
        self.copy_button = QPushButton('Copy')
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.clicked.connect(self._copy)
        for button in (self.regenerate_button, self.copy_button):
            button.setMinimumHeight(34)
            generated_row.addWidget(button)
        self.generated_row = QWidget()
        self.generated_row.setObjectName('transparentRow')
        self.generated_row.setLayout(generated_row)
        layout.addWidget(self.generated_row)

        self.confirm_field = PasswordField('Repeat the password') if confirm else None
        if self.confirm_field is not None:
            layout.addWidget(self.confirm_field)
            self.confirm_field.edit.textChanged.connect(self._on_text)

        self.hint = QLabel('')
        self.hint.setTextFormat(Qt.TextFormat.PlainText)
        self.hint.setObjectName('fieldNote')
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)

        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.buttonToggled.connect(self._on_option)
        self.edit.textChanged.connect(self._on_text)
        self._sync_option_ui()
        self.refresh()

    # --- options ------------------------------------------------------------
    def option(self) -> str:
        for key, button in self.option_buttons.items():
            if button.isChecked():
                return key
        return self.OWN

    def _on_option(self, _button, checked: bool):
        if not checked:
            return
        if self.option() == self.OWN:
            self._generated = ''
            self.field.clear()
            if self.confirm_field is not None:
                self.confirm_field.clear()
        else:
            self._generate()
        self._sync_option_ui()
        self._on_text()

    def _sync_option_ui(self):
        option = self.option()
        self.generated_row.setVisible(option != self.OWN)
        notes = {
            self.OWN: 'Enter your own password, from 12 to 128 characters. The strength shown '
                      'below is only an estimate.',
            self.CHARACTERS: 'The program generated 12 random characters (about '
                             f'{GENERATED_CHARACTERS_BITS:g} bits). Keep a copy in a safe place.',
            self.PASSPHRASE: 'The program generated 6 random words (about '
                             f'{GENERATED_PASSPHRASE_BITS:g} bits). A passphrase is easier to '
                             'remember and to read aloud. Keep a copy in a safe place.',
        }
        self.option_note.setText(notes[option])

    def _generate(self):
        if self.option() == self.CHARACTERS:
            value = generate_characters()
        else:
            value = generate_passphrase()
        self._generated = value
        self.edit.setText(value)
        self.field.toggle.setChecked(True)
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self.copy_button.setText('Copy')

    def _copy(self):
        value = self.text()
        if not value:
            return
        QGuiApplication.clipboard().setText(value)
        self._clipboard_value = value
        self._clipboard_timer.start(CLIPBOARD_CLEAR_SECONDS * 1000)
        _flash_button_text(self.copy_button, f"Copied for {CLIPBOARD_CLEAR_SECONDS} seconds")

    def _clear_clipboard(self):
        if self._clipboard_value is not None and \
                QGuiApplication.clipboard().text() == self._clipboard_value:
            QGuiApplication.clipboard().clear()
        self._clipboard_value = None

    # --- values ---------------------------------------------------------------
    def text(self) -> str:
        return self.field.text()

    def is_generated(self) -> bool:
        return bool(self._generated) and self.text() == self._generated

    def kind(self) -> int:
        """PASSWORD_PASSPHRASE only for an unmodified generated passphrase."""
        if self.option() == self.PASSPHRASE and self.is_generated():
            return PASSWORD_PASSPHRASE
        return PASSWORD_FREE

    def _evaluation(self):
        return evaluate_password(self.text())

    def is_weak(self) -> bool:
        return bool(self.text()) and not self.is_generated() and self._evaluation().level == 'weak'

    def confirm_weak(self, parent: QWidget) -> bool:
        """Ask before using a weak password. Returns True to go on."""
        if not self.is_weak():
            return True
        evaluation = self._evaluation()
        details = '\n'.join('• ' + note for note in evaluation.notes)
        answer = QMessageBox.question(
            parent, 'Weak password',
            (f"This password is weak, about {evaluation.bits:.0f} bits. Someone who obtains the encrypted "
             'content could guess it.\n')
            + (f'\n{details}\n' if details else '')
            + ('\n'
               'A generated password or passphrase is much stronger. Do you want to use this '
               'one anyway?'),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _on_text(self, *_):
        if self._generated and self.text() != self._generated:
            # An edited generated password becomes the user's own password.
            self._generated = ''
            self.option_group.blockSignals(True)
            self.option_buttons[self.OWN].setChecked(True)
            self.option_group.blockSignals(False)
            self._sync_option_ui()
        self.refresh()
        self.changed.emit()

    def refresh(self) -> bool:
        """Update the hint; True when the password can be used (12-128
        characters and, if asked, confirmed). Strength never blocks."""
        password = self.text()
        length = len(unicodedata.normalize('NFC', password))
        valid = False
        self._sync_repeat()
        self._update_strength_bar(password, length)
        if not password:
            message, state = '', ''
        elif length < PASSWORD_MIN_LENGTH:
            message, state = (f"The password needs at least {PASSWORD_MIN_LENGTH} characters. You have entered {length}."), 'error'
        elif length > PASSWORD_MAX_LENGTH:
            message, state = f"The password can have at most {PASSWORD_MAX_LENGTH} characters.", 'error'
        else:
            valid = True
            if self.is_generated():
                bits = (GENERATED_PASSPHRASE_BITS if self.option() == self.PASSPHRASE
                        else GENERATED_CHARACTERS_BITS)
                message, state = f"Strong password, generated by the program. About {bits:g} bits.", 'ok'
            else:
                evaluation = self._evaluation()
                notes = (' ' + ' '.join(evaluation.notes)) if evaluation.notes else ''
                if evaluation.level == 'strong':
                    message, state = (f"Strong password. Estimated strength about {evaluation.bits:.0f} bits."
                                      + notes), 'ok'
                elif evaluation.level == 'medium':
                    message, state = ((f"Medium password. Estimated strength about {evaluation.bits:.0f} bits. A longer or generated "
                                       'password is safer.') + notes), 'weak'
                else:
                    message, state = ((f"Weak password. Estimated strength about {evaluation.bits:.0f} bits. The program will ask you to "
                                       'confirm it.') + notes), 'error'
            if self._needs_repeat():
                confirmation = self.confirm_field.text()
                if not confirmation:
                    message += ' Repeat it below.'
                    valid = False
                elif confirmation != password:
                    message, state, valid = 'The two passwords do not match.', 'error', False
                else:
                    message += ' Confirmed.'
        self.hint.setProperty('state', state)
        self.hint.setText(message)
        self.hint.setVisible(bool(message))
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)
        return valid

    def _needs_repeat(self) -> bool:
        """The password written by the user is entered twice, as in File Secure Suite 3. The one
        generated by the program is not: it cannot contain a typing mistake. If it is edited,
        it becomes the user's own."""
        if self.confirm_field is None:
            return False
        if self.option() == self.OWN:
            return True
        password = self.text()
        return bool(password) and password != self._generated

    def _sync_repeat(self):
        on = self._needs_repeat()
        if self.confirm_field is None or self.confirm_field.isHidden() != on:
            return
        self.confirm_field.setVisible(on)
        if not on:
            self.confirm_field.clear()

    def set_entry_only(self):
        """Only a field to type an existing password (used for decryption)."""
        self._entry_only = True
        for button in self.option_buttons.values():
            button.setVisible(False)
        for widget in (self.option_note, self.generated_row, self.strength_bar, self.hint):
            widget.setVisible(False)

    def _update_strength_bar(self, password: str, length: int):
        if getattr(self, '_entry_only', False):
            self.strength_bar.setVisible(False)
            return
        if not password:
            self.strength_bar.setVisible(False)
            return
        if self.is_generated():
            bits, level = GENERATED_PASSPHRASE_BITS, 'strong'
        else:
            evaluation = self._evaluation()
            bits, level = evaluation.bits, evaluation.level
        if length < PASSWORD_MIN_LENGTH:
            level = 'weak'
        self.strength_bar.setValue(int(min(bits, 90) / 90 * 100))
        self.strength_bar.setProperty('level', level)
        self.strength_bar.style().unpolish(self.strength_bar)
        self.strength_bar.style().polish(self.strength_bar)
        self.strength_bar.setVisible(True)

    def clear(self):
        self._generated = ''
        self.option_group.blockSignals(True)
        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.blockSignals(False)
        self.field.clear()
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self._sync_option_ui()
        self.refresh()


class AesFields(QWidget):
    """Password for encryption: the user's own, random characters or a passphrase
    (as in File Secure Suite 3), with a strength estimate that never blocks. The user's own
    password is entered twice, a generated one is not."""

    def __init__(self, confirm: bool = True, parent=None):
        super().__init__(parent)
        p = QVBoxLayout(self)
        p.setContentsMargins(0, 0, 0, 0)
        p.setSpacing(6)
        p.addWidget(_label('Password', 'fieldLabel'))
        self.chooser = PasswordChooser('Password', confirm=confirm)
        p.addWidget(self.chooser)
        self.password = self.chooser.field
        self.hint = self.chooser.hint

    def checked_password(self) -> str:
        if not self.chooser.refresh():
            raise VaultError(password_problem(self.chooser.text())
                             or 'Repeat the password.')
        return self.chooser.text()

    def kind(self) -> int:
        return self.chooser.kind()

    def confirm_weak(self, parent: QWidget) -> bool:
        return self.chooser.confirm_weak(parent)

    def clear(self):
        self.chooser.clear()


class PasswordEntry(QWidget):
    """Only a field to type the password of content to open."""

    def __init__(self, parent=None):
        super().__init__(parent)
        p = QVBoxLayout(self)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(_label('Password', 'fieldLabel'))
        self.password = PasswordField('Enter the password')
        p.addWidget(self.password)
        self.hint = _label('')
        self.hint.setVisible(False)
        p.addWidget(self.hint)

    def clear(self):
        self.password.clear()
        self.hint.setVisible(False)


class ResultTextBox(QWidget):
    """A recovered text: read-only box, Copy (auto-clearing) and Save text…"""

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setMinimumHeight(120)
        lay.addWidget(self.view)
        self.copy_button = QPushButton('Copy')
        self.copy_button.clicked.connect(self._copy)
        self.save_button = QPushButton('Save text…')
        self.save_button.clicked.connect(self._save)
        self.clear_button = QPushButton('Clear')
        self.clear_button.clicked.connect(self.clear)
        lay.addLayout(_right_row(self.clear_button, self.save_button, self.copy_button))
        lay.addWidget(_label('The text is saved only if you press Save text. Copied text is removed from the '
                             'clipboard after 15 seconds.'))
        self.on_saved = None      # optional callbacks: (path), (reason), ()
        self.on_error = None
        self.on_cleared = None
        self.clear_button.clicked.connect(lambda: self.on_cleared and self.on_cleared())
        self.setVisible(False)

    def show_text(self, text: str):
        self.view.setPlainText(text)
        self.setVisible(True)

    def _copy(self):
        copy_sensitive(self.view.toPlainText())
        _flash_button_text(self.copy_button, 'Copied')

    def _save(self):
        try:
            ensure_private_directory(RECEIVED_DIR)
            default = os.path.join(RECEIVED_DIR, f'text_{timestamp()}.txt')
            path, _ = QFileDialog.getSaveFileName(self, 'Save the text', default, 'Text (*.txt)')
            if not path:
                return
            write_atomic(path, self.view.toPlainText().encode('utf-8'))
        except (OSError, ValueError) as e:
            if self.on_error:
                self.on_error(str(e))
            return
        if self.on_saved:
            self.on_saved(path)
        _flash_button_text(self.save_button, 'Saved')

    def clear(self):
        self.view.clear()
        self.setVisible(False)


def _clear_card_backgrounds(root: QWidget):
    """Layout-only containers inside white cards get no grey page background."""
    containers = (FilePickRow, PasswordField, AesFields, PasswordEntry, ResultTextBox)
    for card in root.findChildren(QFrame, 'card'):
        for child in card.findChildren(QWidget):
            if child.objectName():
                continue
            if type(child) is QWidget or isinstance(child, containers):
                child.setObjectName('cardPage')
                child.style().unpolish(child)
                child.style().polish(child)


def _panel_root(widget: QWidget, title: str, subtitle: str) -> QVBoxLayout:
    root = QVBoxLayout(widget)
    root.setContentsMargins(24, 18, 24, 18)
    root.setSpacing(9)
    root.addWidget(_label(title, 'panelHeading'))
    root.addWidget(_label(f'<b>{subtitle}</b>', 'panelSubheading'))
    return root


# ---------------------------------------------------------------------------
# Create QR
# ---------------------------------------------------------------------------

PREVIEW_SIDE = 220      # pixels: the small preview in Create QR (the full-screen view is large)


TEXT_OR_FILE = 'Each set of QR codes contains a text or a file.'
TEXT_KEPT = 'File selected. Your text is still available in A text.'


class CreatePanel(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)
        self._file = None             # (name, data)
        self._result = None           # {'folder', 'files'}
        self._preview_index = 0
        root = _panel_root(self, 'Create QR',
                           'Turn a text or a small file into QR codes, with or without a '
                           'password.')
        root.addWidget(_label(UNRECOVERABLE_WARNING, state='weak'))
        root.addWidget(collapsible_note(
            'Content\n'
            'A set of QR codes contains one text or one file, up to 100 KB. Drag a file onto '
            'the text box to select it. Your text stays available for a separate set.\n'
            'To deliver a text and a file together, encrypt them in File Secure Suite 3 and '
            'load the .fss3 file here with Not encrypted selected. The file is already '
            'protected.\n'
            '\n'
            'Protection\n'
            '• Not encrypted. Anyone who sees the code can read it. A short text can be read by '
            'any phone camera.\n'
            '• Password. The content and the file name are encrypted with AES-256. A QR code '
            'can be photographed without your knowledge, so its security depends on the '
            'password. Prefer a generated password or passphrase.\n'
            '\n'
            'FSS3 file\n'
            'With a password you can also save an .fss3 file. It holds the same encrypted content as '
            'the QR codes, opens with the same password in File Secure Suite 3 and FSS3 Mobile, and '
            'is saved in the folder of the set.\n'
            '\n'
            'Kinds of QR code\n'
            'Fixed codes hold up to 8 KB. If one code is not enough, the program creates a set and '
            'shows how many codes it has. Larger content, up to 100 KB, uses an animated QR. The '
            'most suitable kind is selected automatically.\n'
            '• Screen or webcam. Small codes, easy to scan with a webcam or a phone. 8 KB need about '
            '10 codes.\n'
            '• Print or scan. Each code holds three times as much, so 8 KB need about 4. The finer '
            'detail requires a scan or a sharp photo, read in Decode QR. Print each code at least '
            '6 cm wide.\n'
            '• Animated QR. A sequence shown on the screen and saved as an MP4 video. The receiver '
            'can start at any point and does not need every frame.\n'
            '\n'
            'Delivery\n'
            '• Send pictures and videos as documents. The compression applied to photos can '
            'make the codes unreadable.\n'
            '• Share the password through a separate channel, for example by phone.\n'
            '• Each set is stored in its own folder inside qrcodes.'))

        # 1. What
        card, lay = _card()
        lay.addWidget(_label('1. What to encode', 'cardTitle'))
        _g, self.what = _toggle_group(self, lay, (('text', 'A text'), ('file', 'A file')))
        self.what_note = _label(TEXT_OR_FILE)
        lay.addWidget(self.what_note)
        self.text_page = QWidget()
        p = QVBoxLayout(self.text_page)
        p.setContentsMargins(0, 0, 0, 0)
        self.text_edit = TextDropEdit(self._files_dropped)
        self.text_edit.setPlaceholderText('Type or paste a text, or drag a file here')
        self.text_edit.setMinimumHeight(90)
        self.text_edit.setMaximumHeight(150)
        p.addWidget(self.text_edit)
        self.text_count = _label('')
        clear_text = QPushButton('Clear')
        clear_text.clicked.connect(self.text_edit.clear)
        line = QHBoxLayout()
        line.addWidget(self.text_count, 1)
        line.addWidget(clear_text)
        p.addLayout(line)
        lay.addWidget(self.text_page)
        self.file_page = QWidget()
        p = QVBoxLayout(self.file_page)
        p.setContentsMargins(0, 0, 0, 0)
        self.file_pick = FilePickRow('Choose the file', 'All files (*)')
        self.file_pick.changed = self._file_changed
        p.addWidget(self.file_pick)
        self.file_note = _label('')
        self.file_note.setVisible(False)
        p.addWidget(self.file_note)
        lay.addWidget(self.file_page)
        root.addWidget(card)

        # 2. Encryption
        card, lay = _card()
        lay.addWidget(_label('2. Encryption', 'cardTitle'))
        _g, self.enc = _toggle_group(self, lay, (
            ('N', 'Not encrypted'), ('A', 'Password (AES)')))
        self.plain_page = QWidget()
        p = QVBoxLayout(self.plain_page)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(_label('Anyone who sees or photographs these codes can read them.',
                           state='weak'))
        self.readable_check = QCheckBox('Readable by any phone')
        self.readable_check.setChecked(True)
        p.addWidget(self.readable_check)
        lay.addWidget(self.plain_page)
        self.aes_fields = AesFields()
        aes_box = QWidget()
        p = QVBoxLayout(aes_box)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(self.aes_fields)
        p.addWidget(_label('Never send the password together with the QR codes.'))
        self.fss3_check = QCheckBox('Also save an .fss3 file with the same password')
        p.addWidget(self.fss3_check)
        self.aes_page = aes_box
        lay.addWidget(self.aes_page)
        root.addWidget(card)

        # 3. Kind of QR codes - guided by size: the recommended one is preselected
        card, lay = _card()
        lay.addWidget(_label('3. Kind of QR codes', 'cardTitle'))
        _g, self.profile = _toggle_group(self, lay, (
            ('webcam', ''), ('dense', ''), ('animated', '')), vertical=True)   # long labels: one per row
        self._profile_manual = False
        self._updating = False
        self.profile_note = _label('')
        lay.addWidget(self.profile_note)
        root.addWidget(card)

        self.estimate = _label('')
        root.addWidget(self.estimate)
        self.create_button = QPushButton('Create QR codes')
        self.create_button.setObjectName('primaryButton')
        self.create_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.create_button.clicked.connect(self._create)
        root.addWidget(self.create_button)
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        root.addWidget(self.progress)
        self.status = StatusStrip()
        root.addWidget(self.status)

        # Result preview
        self.result_card, lay = _card()
        lay.addWidget(_label('QR codes created', 'cardTitle'))
        self.preview = QLabel()
        self.preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview.setMinimumHeight(PREVIEW_SIDE)
        lay.addWidget(self.preview)
        self.preview_count = _label('', 'previewCount')
        self.preview_count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.preview_count)
        self.preview_caption = _label('')
        self.preview_caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.preview_caption)
        self.prev_button = QPushButton('◀ Previous')
        self.prev_button.clicked.connect(lambda: self._show_preview(self._preview_index - 1))
        self.next_button = QPushButton('Next ▶')
        self.next_button.clicked.connect(lambda: self._show_preview(self._preview_index + 1))
        open_button = QPushButton('Open folder')
        open_button.clicked.connect(lambda: self._result and open_folder(self._result['folder']))
        clear_button = QPushButton('Clear result')
        clear_button.clicked.connect(self._clear_result)
        lay.addLayout(_right_row(clear_button, open_button, self.prev_button, self.next_button))
        self.fullscreen_button = QPushButton('Show full screen')
        self.fullscreen_button.clicked.connect(self._show_fullscreen)
        lay.addLayout(_right_row(self.fullscreen_button))
        lay.addWidget(_label('Each set is saved in its own folder inside qrcodes.'))
        self.result_card.setVisible(False)
        root.addWidget(self.result_card)
        self.clear_all_button = add_clear_all(
            root, self._clear_all, 'the text, the file, the password and the QR codes')
        root.addStretch(1)

        for key, b in self.what.items():
            b.toggled.connect(lambda c, k=key: c and self._what_changed())
        for key, b in self.profile.items():
            b.toggled.connect(lambda c, k=key: c and self._update_estimate())
            b.pressed.connect(self._profile_clicked)   # before 'toggled', so the choice is kept
        for key, b in self.enc.items():
            b.toggled.connect(lambda c, k=key: c and self._enc_changed())
        self.text_edit.textChanged.connect(self._update_estimate)
        self.readable_check.toggled.connect(self._update_estimate)
        self.what['text'].setChecked(True)
        self.profile['webcam'].setChecked(True)
        self.enc['N'].setChecked(True)
        self._what_changed()
        self._enc_changed()

    # ------------------------------------------------------------------ state
    def _mode(self, group: dict) -> str:
        return next((k for k, b in group.items() if b.isChecked()), next(iter(group)))

    def _profile_clicked(self):
        self._profile_manual = True

    def _what_changed(self):
        text = self._mode(self.what) == 'text'
        self._profile_manual = False
        self._note(TEXT_OR_FILE)
        self.text_page.setVisible(text)
        self.file_page.setVisible(not text)
        self._enc_changed()

    def _note(self, text: str, state: str = ''):
        self.what_note.setText(text)
        _set_state(self.what_note, state)

    def _files_dropped(self, paths: list):
        """A file dragged or pasted on the text box: it is loaded in 'A file', the text stays."""
        try:
            path = single_file(paths)
        except VaultError as e:
            self._note(f'⚠ {e}', 'error')
            return
        self.what['file'].setChecked(True)
        self.file_pick.set_path(path)
        if self._file and self.text_edit.toPlainText().strip():
            self._note(TEXT_KEPT, 'ok')

    def _enc_changed(self):
        alg = self._mode(self.enc)
        self.plain_page.setVisible(alg == 'N')
        self.readable_check.setVisible(alg == 'N' and self._mode(self.what) == 'text')
        self.aes_page.setVisible(alg == 'A')
        self._update_estimate()

    def _file_changed(self):
        self.status.clear()
        path = self.file_pick.path()
        self._file = None
        self._profile_manual = False
        if not path:
            self.file_note.setVisible(False)
            self._update_estimate()
            return
        try:
            self._file = read_input_file(path, MAX_CREATE_SOURCE)
            name, data = self._file
            notes = [f"{human_size(len(data))}. The file name “{name}” is included in the QR codes."]
            warn = risky_file_note(name)
            if warn:
                notes.append('⚠ ' + warn)
            if private_key_unprotected(data):
                notes.append('⚠ ' + UNPROTECTED_KEY_MESSAGE)
            self.file_note.setText('\n'.join(notes))
            _set_state(self.file_note, 'weak' if (warn or private_key_unprotected(data)) else '')
        except VaultError as e:
            message = f'⚠ {e}'
            if 'limit' in str(e):
                message += ' Encrypt larger files with File Secure Suite 3.'
            self.file_note.setText(message)
            _set_state(self.file_note, 'error')
        self.file_note.setVisible(True)
        self._update_estimate()

    def _content(self) -> tuple:
        """(kind, data, name)."""
        if self._mode(self.what) == 'text':
            return 'text', self.text_edit.toPlainText().encode('utf-8'), ''
        if not self._file:
            return 'file', b'', ''
        return 'file', self._file[1], self._file[0]

    PROFILE_NAMES = {'webcam': 'Screen or webcam', 'dense': 'Print or scan', 'animated': 'Animated QR'}
    PROFILE_NOTES = {
        'webcam': 'Small codes, easy to scan from a screen or from paper.',
        'dense': 'Fewer codes with more data in each. Read them from a scan or a sharp photo.',
        'animated': 'One code that changes on the screen, also saved as a video. For larger content.',
    }

    def _update_estimate(self, *_):
        if not hasattr(self, 'estimate') or self._updating:
            return
        self._updating = True
        try:
            self._refresh_choice()
        finally:
            self._updating = False

    def _refresh_choice(self):
        kind, data, name = self._content()
        alg = self._mode(self.enc)
        readable = alg == 'N' and kind == 'text' and self.readable_check.isChecked()
        rec = recommend_profile(kind, data, name, alg, readable)
        limit = MAX_CREATE_SOURCE
        if kind == 'text':
            over = len(data) > limit
            self.text_count.setText(f'{len(data)} bytes' + (f", over the limit of {human_size(limit)}"
                                                            if over else ''))
            _set_state(self.text_count, 'error' if over else '')
        # The three choices, with counts, reasons and the recommendation
        for key, button in self.profile.items():
            option = rec['options'].get(key)
            title = self.PROFILE_NAMES[key]
            if not data:
                button.setText(title)
                button.setEnabled(True)
            elif option['ok']:
                n = option['count']
                up_to = 'up to ' if alg == 'N' and not readable and n > 1 else ''
                tag = '   ✓ Recommended' if key == rec['recommended'] else ''
                if key == 'animated':
                    button.setText(f'{title}{tag}')
                else:
                    button.setText(f"{title}   {up_to}{n} QR code{'s' if n > 1 else ''}{tag}")
                button.setEnabled(True)
            else:
                button.setText(f"{title}   {option['why']}")
                button.setEnabled(False)
        current = self._mode(self.profile)
        if rec['recommended'] and (not self._profile_manual
                                   or not self.profile[current].isEnabled()):
            self.profile[rec['recommended']].setChecked(True)
        elif not self.profile[current].isEnabled():
            self.profile['dense'].setChecked(True) if self.profile['dense'].isEnabled() else None
        profile = self._mode(self.profile)
        self.profile_note.setText(self.PROFILE_NOTES.get(profile, ''))
        # Summary above the button
        if not data:
            self.estimate.setVisible(False)
            return
        option = rec['options'].get(profile, {})
        if len(data) > limit:
            self.estimate.setText((f"⚠ The content is {human_size(len(data))} and the limit is {human_size(limit)}. Encrypt it with File Secure Suite 3"
                                   ' and send the file.'))
            _set_state(self.estimate, 'error')
        elif not option.get('ok'):
            why = option.get('why', '')
            if readable:
                self.estimate.setText(('⚠ The text is too long for one readable QR code. Turn off “Readable by any '
                                       'phone” to create a set.'))
            else:
                self.estimate.setText('⚠ This kind of QR code is not available for this content.')
            _set_state(self.estimate, 'error')
        else:
            n = option['count']
            if readable:
                text = ''
            elif profile == 'animated':
                text = (f"The animation lasts {'up to ' if alg == 'N' else 'about '}{option['seconds']} seconds.")
            else:
                text = ''            # the number of codes is already on the button
            self.estimate.setText(text)
            _set_state(self.estimate, '')
        self.estimate.setVisible(bool(self.estimate.text()))

    # ----------------------------------------------------------------- create
    def _create(self):
        self.status.clear()
        kind, data, name = self._content()
        alg = self._mode(self.enc)
        profile = self._mode(self.profile)
        fingerprint = ''
        direct = None
        try:
            if kind == 'file' and not self._file:
                raise VaultError('Choose a file first.')
            direct = fss3_ready_container(kind, data)
            if direct is not None:
                alg = 'A'
                prepared = prepare_fss3_container(direct, profile)
            else:
                password, password_kind = '', PASSWORD_FREE
                if alg == 'A':
                    password = self.aes_fields.checked_password()
                    password_kind = self.aes_fields.kind()
                    if not self.aes_fields.confirm_weak(self):
                        return
                readable = alg == 'N' and kind == 'text' and self.readable_check.isChecked()
                prepared = prepare_content(kind, data, name, alg, profile, password=password,
                                           password_kind=password_kind, readable=readable)
        except VaultError as e:
            self.status.show_error('Cannot create the QR codes', str(e))
            log_operation('QR create', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', log_reason(str(e)))
            return
        if prepared.get('animated'):
            self._start_animation(prepared, kind, name, alg, fingerprint)
            return
        total = len(prepared['parts'])
        self.progress.setRange(0, total)
        self.progress.setValue(0)
        self.progress.setVisible(True)
        self.create_button.setEnabled(False)

        def tick(i, t):
            self.progress.setValue(i)
            QApplication.processEvents()
        try:
            result = save_qr_set(prepared, name or 'message', profile, progress=tick)
        except Exception as e:
            self.status.show_error('Cannot save the QR codes', str(e))
            log_operation('QR create', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', log_reason(str(e)))
            return
        finally:
            self.progress.setVisible(False)
            self.create_button.setEnabled(True)
        self.aes_fields.clear()       # a one-shot password is not kept on screen
        self._result = result
        detail = (f"{total} QR code{'s' if total > 1 else ''} saved in\n"
                  f"{result['folder']}")
        if direct is not None:
            detail += '\nThis content was already encrypted in FSS3. It opens with its own password.'
        detail += self._save_fss3(prepared, result['folder'])
        self.status.show_success('QR codes created', detail)
        log_operation('QR create', f'{kind} ({ALG_SUFFIX[alg]}, {profile}, {total} parts)', 'ok',
                      fingerprint, '')
        self._show_preview(0)
        self.result_card.setVisible(True)

    def _save_fss3(self, prepared: dict, folder: str) -> str:
        """The option 'Also save an .fss3 file': the same encrypted content as the QR codes, in
        their folder. Returns the line for the result ('' when it was not asked for)."""
        if prepared['alg'] != 'A' or not self.fss3_check.isChecked():
            return ''
        try:
            path = unique_path(folder, os.path.basename(folder) + '.fss3')
            write_atomic(path, bytes(prepared['blob']))
        except (OSError, ValueError) as e:
            return ('\n'
                    f"⚠ The .fss3 file was not saved. {e}")
        return ('\n'
                'The .fss3 file with the same password is saved in\n'
                f"{path}")

    def _start_animation(self, prepared: dict, kind: str, name: str, alg: str, fingerprint: str):
        """Saves the animated QR as a video in its own folder, then offers to play it full screen."""
        encoder = prepared['encoder']
        video_path, video_note = '', ''
        try:
            ensure_private_directory(QR_DIR)
            folder = unique_path(QR_DIR, qr_set_folder_name(name or 'message', alg))
            ensure_private_directory(folder)
            if video_available() is None:
                video_path = os.path.join(folder, os.path.basename(folder) + '_animated.mp4')
                total = animation_video_frames(encoder.k)
                self.progress.setRange(0, total)
                self.progress.setValue(0)
                self.progress.setVisible(True)
                self.create_button.setEnabled(False)

                def tick(i, t):
                    self.progress.setValue(i)
                    QApplication.processEvents()
                write_animation_video(encoder, video_path, progress=tick)
            else:
                video_note = ('\n'
                              '⚠ The video was not saved. ') + video_available()
        except Exception as e:
            self.status.show_error('Cannot save the animated QR', str(e))
            log_operation('QR animate', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', log_reason(str(e)))
            return
        finally:
            self.progress.setVisible(False)
            self.create_button.setEnabled(True)
        self.aes_fields.clear()
        self._result = {'folder': folder, 'files': [], 'video': video_path, 'encoder': encoder}
        frames = animation_video_frames(encoder.k)
        detail = ''
        if video_path:
            detail = ((f"Video of {max(1, round(frames / ANIMATION_VIDEO_FPS))} seconds saved in\n"
                       f"{video_path}\n"
                       'The receiver can add it in Decode QR.'))
        detail += video_note
        detail += self._save_fss3(prepared, folder)
        self.status.show_success('Animated QR created', detail.strip())
        log_operation('QR animate', f'{kind} ({ALG_SUFFIX[alg]}, {encoder.k} pieces)', 'ok',
                      fingerprint, '')
        self._show_preview(0)
        self.result_card.setVisible(True)

    def _show_preview(self, index: int):
        if not self._result:
            return
        animated = 'encoder' in self._result
        self.prev_button.setVisible(not animated)
        self.next_button.setVisible(not animated)
        if animated:
            image = render_qr_image(self._result['encoder'].frame_text(0), 'M', 3, '', mask=2)
            self.preview.setPixmap(QPixmap.fromImage(image).scaled(
                PREVIEW_SIDE, PREVIEW_SIDE, Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.FastTransformation))
            self.preview_count.setText('Animated QR')
            video = self._result.get('video')
            self.preview_caption.setText(os.path.basename(video) if video else 'Shown on screen only')
            return
        files = self._result['files']
        index = max(0, min(index, len(files) - 1))
        self._preview_index = index
        pix = QPixmap(files[index])
        if not pix.isNull():
            side = PREVIEW_SIDE
            pix = pix.scaled(side, side, Qt.AspectRatioMode.KeepAspectRatio,
                             Qt.TransformationMode.SmoothTransformation)
        self.preview.setPixmap(pix)
        self.preview_count.setText(f'{index + 1}/{len(files)}')
        self.preview_caption.setText(os.path.basename(files[index]))
        self.prev_button.setEnabled(index > 0)
        self.next_button.setEnabled(index < len(files) - 1)

    def _show_fullscreen(self):
        if not self._result:
            return
        if 'encoder' in self._result:
            self._animation = AnimatedQrWindow(self._result['encoder'], self.window())
            self._animation.showMaximized()
            return
        self._slideshow = QrSlideshow(self._result['files'], self._preview_index, self.window())
        self._slideshow.showMaximized()

    def _clear_result(self):
        self._result = None
        self.preview.clear()
        self.result_card.setVisible(False)
        self.status.clear()

    def _clear_all(self):
        """Empties the page: text, file, password and result. The saved QR codes stay."""
        self.text_edit.clear()
        self.file_pick.clear()
        self.aes_fields.clear()
        self.fss3_check.setChecked(False)
        self._clear_result()
        self._profile_manual = False
        self._note(TEXT_OR_FILE)
        self._update_estimate()

    def clear_secrets(self):
        self.aes_fields.clear()


# ---------------------------------------------------------------------------
# Decode QR
# ---------------------------------------------------------------------------

class DecodeWorker(QObject):
    picture_done = Signal(str, list, str)     # path, payloads, error
    finished = Signal()
    failed = Signal(str)

    def __init__(self, paths: list):
        super().__init__()
        self._paths = paths
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        for path in self._paths:
            if self._stop:
                break
            try:
                self.picture_done.emit(path, decode_picture(path), '')
            except VaultError as e:
                self.picture_done.emit(path, [], str(e))
            except Exception as e:
                self.picture_done.emit(path, [], f"Unexpected error. {e}")
        self.finished.emit()


class OpenItemCard(QFrame):
    """One content that was read, in two steps: the password when it is protected, then
    only the content. Without a password the content is shown at once."""

    def __init__(self, operation: str, parent=None):
        super().__init__(parent)
        self._operation = operation
        self.setObjectName('card')
        self._item = None
        self._source = ''
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(8)
        self.title = _label('', 'cardTitle')
        lay.addWidget(self.title)
        self.info = _label('')
        lay.addWidget(self.info)
        self.aes = PasswordEntry()
        lay.addWidget(self.aes)
        self.open_button = QPushButton('Open')
        self.open_button.setObjectName('primaryButton')
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self._open)
        lay.addWidget(self.open_button)
        self.status = StatusStrip()
        lay.addWidget(self.status)
        self.text_box = ResultTextBox()
        self.text_box.on_saved = self._text_saved
        self.text_box.on_error = lambda reason: self.status.show_error('Cannot save the text', reason)
        self.text_box.on_cleared = self._text_cleared
        lay.addWidget(self.text_box)
        self._folder = RECEIVED_DIR
        self.folder_button = QPushButton('Open folder')
        self.folder_button.clicked.connect(lambda: open_folder(self._folder))
        self._folder_row = QWidget()
        r = _right_row(self.folder_button)
        r.setContentsMargins(0, 0, 0, 0)
        self._folder_row.setLayout(r)
        self._folder_row.setVisible(False)
        lay.addWidget(self._folder_row)
        self.setVisible(False)

    def set_item(self, item: dict, source: str = ''):
        """`source` (a file name) is shown under the title."""
        self.clear()
        self._item = item
        self._source = source
        self._ask()
        self.setVisible(True)
        if item_algorithm_needed(item) == 0:
            self._open()

    def _ask(self):
        """First step: the password. For a content without one, only the Open button."""
        item = self._item
        protected = item_algorithm_needed(item) == 1
        self.title.setText('Enter the password' if protected else 'Content')
        notes = [self._source] if self._source else []
        if item.get('version') == 1:
            notes.append('Made with QRVaultLink 1.0.')
        self.info.setText('\n'.join(notes))
        self.info.setVisible(bool(notes))
        self.aes.setVisible(protected)
        self.aes.hint.setVisible(False)
        self.open_button.setVisible(True)
        if protected:
            self.aes.password.edit.setFocus()

    def _open(self):
        self.status.clear()
        item = self._item
        if item is None:
            return
        need = item_algorithm_needed(item)
        try:
            if need == 1:
                if not self.aes.password.text():
                    raise VaultError('Enter the password.')
                opened = decrypt_item(item, password=self.aes.password.text())
            else:
                opened = {'kind': item['kind'], 'name': item['name'], 'data': item['data']}
            if opened['kind'] == 'text':
                try:
                    text = opened['data'].decode('utf-8')
                except UnicodeDecodeError:
                    raise VaultError('The recovered text is damaged.')
                self.text_box.show_text(text)
                self.title.setText('Text')
            else:
                ensure_not_executable(opened['name'], opened['data'])
                # One recovered item is saved once: opening it again shows the same file.
                path = item.get('saved_path', '')
                already = bool(path) and os.path.isfile(path)
                if not already:
                    path, _ = save_received(opened['name'], opened['data'])
                    item['saved_path'] = path
                detail = ('Already saved in' if already else 'Saved in') + f'\n{path}'
                warn = risky_file_note(opened['name'])
                if warn:
                    detail += '\n⚠ ' + warn
                reason = fss_only_reason(opened['data'])
                if reason:
                    detail += '\n⚠ ' + reason
                self.title.setText('File')
                self.status.show_success(f'{opened["name"]}', detail + '\nThe saved file is not encrypted.')
                self._folder = os.path.dirname(path)
                self._folder_row.setVisible(True)
        except VaultError as e:
            self.status.show_error('Cannot open it', str(e))
            log_operation(self._operation, ALG_SUFFIX.get(item['alg'], '?'), 'error', '',
                          log_reason(str(e)))
            return
        except OSError as e:
            self.status.show_error('Cannot save the file', str(e))
            log_operation(self._operation, ALG_SUFFIX.get(item['alg'], '?'), 'error', '', 'file write error')
            return
        self.aes.clear()
        self.aes.setVisible(False)          # second step: only the content
        self.open_button.setVisible(False)
        log_operation(self._operation, f'{opened["kind"]} ({ALG_SUFFIX.get(item["alg"], "?")})', 'ok', '', '')

    def _text_saved(self, path: str):
        self.status.show_success('Text saved', ('Saved in\n'
                                                f"{path}"))
        self._folder = os.path.dirname(path)
        self._folder_row.setVisible(True)

    def _text_cleared(self):
        """Clear on the text: back to the first step."""
        self.status.clear()
        self._folder_row.setVisible(False)
        if self._item is not None:
            self._ask()

    def clear(self):
        self._item = None
        self.aes.clear()
        self.text_box.clear()
        self.status.clear()
        self._folder_row.setVisible(False)
        self.setVisible(False)


class ContentList(QFrame):
    """The contents of one reading. It appears only when there is more than one."""

    def __init__(self, card: OpenItemCard, parent=None):
        super().__init__(parent)
        self.setObjectName('card')
        self._card = card
        self.count = 0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(6)
        self.title = _label('', 'cardTitle')
        lay.addWidget(self.title)
        self._box = QVBoxLayout()
        self._box.setSpacing(6)
        lay.addLayout(self._box)
        self.setVisible(False)

    def add(self, item: dict, source: str, show: bool):
        what = ('Protected with a password' if item['kind'] == 'encrypted' else
                'Text' if item['kind'] == 'text' else f'File “{item["name"]}”')
        button = QPushButton(f'{source}   {what}' if source else what)
        button.setObjectName('checkToggle')
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(lambda: self._card.set_item(item, source))
        self._box.addWidget(button)
        self.count += 1
        self.title.setText(f'{self.count} contents read. Choose which one to open.')
        self.setVisible(self.count > 1)
        if show:
            self._card.set_item(item)

    def clear(self):
        while self._box.count():
            w = self._box.takeAt(0).widget()
            if w:
                w.hide()
                w.deleteLater()
        self.count = 0
        self.setVisible(False)
        self._card.clear()


class VideoDecodeWorker(QObject):
    """Reads every frame of a video and reports the QR texts found."""
    progress = Signal(int, int)
    payloads = Signal(list)
    failed = Signal(str)
    finished = Signal(int, int)       # frames read, frames with a QR code

    def __init__(self, path: str):
        super().__init__()
        self._path = path
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        cap, temp, frames, found = None, None, 0, 0
        try:
            cap, temp = open_video(self._path)
            total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            last = []
            while not self._stop and frames < MAX_VIDEO_FRAMES:
                ok, frame = cap.read()
                if not ok or frame is None:
                    break
                frames += 1
                texts = decode_frame(cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY))
                if texts:
                    found += 1
                    fresh = [t for t in texts if t not in last]
                    last = texts
                    if fresh:
                        self.payloads.emit(fresh)
                if frames % 5 == 0:
                    self.progress.emit(frames, total)
        except VaultError as e:
            self.failed.emit(str(e))
        except Exception as e:
            self.failed.emit(f"The video could not be read. {e}")
        finally:
            if cap is not None:
                cap.release()
            if temp:
                try:
                    os.unlink(temp)
                except OSError:
                    pass
            self.finished.emit(frames, found)


DECODE_FILE_LIMIT = 25 * 1024 * 1024      # an .fss3 file opened here, as in the mobile apps


class DecodePanel(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.assembler = Assembler()
        self._thread = None
        self._worker = None
        self._queue = []
        self._discard = False
        self._text_incomplete = False
        self._show_next = True
        self._problems, self._read_names = [], []
        root = _panel_root(self, 'Decode QR',
                           'Read QR codes from pictures and videos, or from their text.')
        self.setAcceptDrops(True)          # anything can be dropped anywhere on the page
        readers = readers_available()
        if not readers:
            root.addWidget(_label('⚠ No QR reader is installed. Install it with:  pip install zxing-cpp', state='error'))
        root.addWidget(collapsible_note(
            ('QR pictures and videos\n'
             '• Add pictures, scans, folders or an MP4 video. Drag them onto the page or use'
             ' the buttons.\n'
             '• The parts of a set can be added in any order and at different times. Missing'
             ' parts are listed.\n'
             '• Photograph the whole code from above, in even light and without reflections.'
             ' Film an animated QR for the whole time shown.\n'
             '\n'
             'Text of a QR code\n'
             'If you read the code with another app, copy its complete text and paste it in '
             'Text or .fss3 file. For a set, paste the text of all the codes. SonarLink '
             'packets are read in the same way.\n'
             '\n'
             'Result\n'
             '• If the content is protected, the program asks for the password. Otherwise it '
             'shows the content at once.\n'
             '• Files are saved in the received folder and are no longer encrypted. Texts '
             'are saved only if you press Save text.\n'
             '\n'
             'FSS3 content\n'
             'Text or .fss3 file also opens FSS3 messages and .fss3 files protected with a '
             'password, up to 25 MB. Content encrypted with keys, key files and messages '
             'with attached files require File Secure Suite 3. The program tells you when '
             'this is the case.')
            + (('\n'
                '\n'
                'QR readers in use\n') + ', '.join(readers) + '.' if readers else '')))

        # Step 1, reading. It closes when something was read in full.
        self.input_area = QWidget()
        page, root = root, QVBoxLayout(self.input_area)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(9)
        page.addWidget(self.input_area)
        root.addWidget(_label('Drag a file onto the page and the program opens the right section.'))
        _g, self.source = _toggle_group(self, root, (('qr', 'QR pictures and videos'),
                                                     ('text', 'Text or .fss3 file')))
        card, lay = _card()
        self.qr_page = card
        lay.addWidget(_label('QR pictures and videos', 'cardTitle'))
        add_files = QPushButton('Add pictures…')
        add_files.clicked.connect(self._add_files)
        add_folder = QPushButton('Add a folder…')
        add_folder.clicked.connect(self._add_folder)
        self.add_video_button = QPushButton('Add a video…')
        self.add_video_button.clicked.connect(self._add_video)
        lay.addLayout(_right_row(add_folder, add_files, self.add_video_button))
        if video_available():
            self.add_video_button.setEnabled(False)
            lay.addWidget(_label('⚠ ' + video_available(), state='weak'))
        self.drop_zone = DropZone('Drag pictures, a folder or a video here', self.add_dropped)
        lay.addWidget(self.drop_zone)
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        lay.addWidget(self.progress)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMinimumHeight(110)
        self.log_view.setPlaceholderText('The files read and the codes found are listed here.')
        lay.addWidget(self.log_view)
        self.sets_label = _label('')
        lay.addWidget(self.sets_label)
        root.addWidget(card)

        card, lay = _card()
        self.text_page = card
        lay.addWidget(_label('Text or .fss3 file', 'cardTitle'))
        lay.addWidget(_label(('Paste the text of a QR code read with another app, or add an encrypted message'
                              ' or .fss3 file.')))
        self.paste_edit = TextDropEdit(self.add_dropped, self._open_text)
        self.paste_edit.setMinimumHeight(110)
        self.paste_edit.setPlaceholderText('Paste the text here, or drag an .fss3 file')
        lay.addWidget(self.paste_edit)
        self.text_note = _label('')
        self.text_note.setVisible(False)
        lay.addWidget(self.text_note)
        clear_text = QPushButton('Clear')
        clear_text.clicked.connect(self._clear_text)
        choose = QPushButton('Choose file…')
        choose.clicked.connect(self._choose_file)
        paste_button = QPushButton('Paste')
        paste_button.clicked.connect(self._paste)
        open_text = QPushButton('Read text')
        open_text.setObjectName('primaryButton')
        open_text.clicked.connect(self._open_text)
        lay.addLayout(_right_row(clear_text, choose, paste_button, open_text))
        root.addWidget(card)
        for key, button in self.source.items():
            button.toggled.connect(lambda c, k=key: c and self._show_source(k))
        self.source['qr'].setChecked(True)

        # Step 2, password and content.
        root = page
        self.done_bar, lay = _card()
        self.done_label = _label('', state='ok')
        self.done_problem = _label('', state='weak')
        another = QPushButton('Read another')
        another.clicked.connect(lambda: self.reset(keep_section=True))
        line = QHBoxLayout()
        line.addWidget(self.done_label, 1)
        line.addWidget(another)
        lay.addLayout(line)
        lay.addWidget(self.done_problem)
        self.done_bar.setVisible(False)
        root.addWidget(self.done_bar)
        self.open_card = OpenItemCard('QR decode')
        self.contents = ContentList(self.open_card)
        root.addWidget(self.contents)
        root.addWidget(self.open_card)
        self.clear_all_button = add_clear_all(
            root, self.reset, 'the QR codes read, the text, the password and the content')
        root.addStretch(1)

    # -------------------------------------------------------------- the two steps
    def _show_done(self, sources: list, problems: list):
        """Closes the reading part: one line says what was read, the password or the content follows."""
        names = sources[0] if len(sources) == 1 else f'{len(sources)} files'
        self.done_label.setText(f'✓ {names} read.')
        self.done_problem.setText('\n'.join('⚠ ' + p for p in problems[:5]))
        self.done_problem.setVisible(bool(problems))
        self.input_area.setVisible(False)
        self.done_bar.setVisible(True)

    def _new_reading(self):
        """A new reading replaces a complete one; an incomplete set is kept and goes on."""
        if self.contents.count and not self.assembler.incomplete():
            self.reset(keep_section=True)

    # --------------------------------------------------------- text or file
    def _show_source(self, key: str):
        self.qr_page.setVisible(key == 'qr')
        self.text_page.setVisible(key == 'text')

    def _text_note(self, text: str, state: str = ''):
        self.text_note.setText(text)
        self.text_note.setVisible(bool(text))
        _set_state(self.text_note, state)

    def _clear_text(self):
        self.paste_edit.clear()
        self._text_incomplete = False
        self._text_note('')

    def _paste(self):
        """Paste button: reads the clipboard (files too). It adds to the text already pasted
        only when that is an incomplete set of codes."""
        if not self._text_incomplete:
            self.paste_edit.clear()
        self.paste_edit.insertFromMimeData(QGuiApplication.clipboard().mimeData())

    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Choose a text or an .fss3 file', RECEIVED_DIR if os.path.isdir(RECEIVED_DIR) else APP_DIR,
            'Encrypted files and texts (*.fss3 *.b64 *.txt);;All files (*)')
        if path:
            self.add_dropped([path])

    def _open_text(self):
        """Reads the text in the box. It stays there when something is missing or wrong."""
        text = self.paste_edit.toPlainText()
        if not text.strip():
            self._text_note('⚠ Paste a text first.', 'error')
            return
        self._show_next = True
        if self._read_content(text, 'The text'):
            self.paste_edit.clear()
            self._show_done(['The text'], [])

    def _open_file(self, path: str) -> bool:
        name = os.path.basename(path)
        try:
            data = read_limited(path, DECODE_FILE_LIMIT)
        except (OSError, ValueError):
            self._text_note((f"⚠ {name} could not be read or exceeds the limit of {human_size(DECODE_FILE_LIMIT)}. Open larger files in File"
                             ' Secure Suite 3.'), 'error')
            return False
        return self._read_content(data, name)

    def _read_content(self, content, source: str) -> bool:
        """An FSS3 container (bytes) or any text of the ecosystem: adds it to the contents read."""
        self._text_incomplete = False
        try:
            if isinstance(content, bytes) and content[:3] == b'FSS':
                encrypted_kind(content)
                found = {'container': content}
            else:
                text = content if isinstance(content, str) else content.decode('utf-8-sig', errors='replace')
                if PUBLIC_KEY_BEGIN in text:
                    raise VaultError(PUBLIC_KEY_MESSAGE)
                found = eco_read_text(text)
                if found is not None and 'container' in found:
                    encrypted_kind(found['container'])
        except (EcoTextError, VaultError) as e:
            self._text_incomplete = isinstance(e, EcoTextError) and 'missing' in str(e)
            self._text_note(f"⚠ {e}" if source == 'The text' else f"⚠ {source}. {e}", 'error')
            return False
        if found is None:
            self._text_note((f"⚠ {source} does not contain anything to decode. You can open the text of QR codes, "
                             'SonarLink packets and FSS3 content with a password.'), 'error')
            return False
        if 'container' in found:
            item = {'version': 2, 'alg': 'A', 'kind': 'encrypted', 'name': '', 'data': found['container'],
                    'readable': False}
        else:
            item = {'version': 2, 'alg': 'N', 'kind': 'file' if found['file'] else 'text',
                    'name': found['name'], 'data': found['plain'], 'readable': False}
        self._text_note('')
        self.assembler.items.append(item)
        self._add_item(item, '' if source == 'The text' else source)
        return True

    # ------------------------------------------- drop anywhere on the page
    def dragEnterEvent(self, event):
        if dropped_local_paths(event) or event.mimeData().hasText():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event):
        paths = dropped_local_paths(event)
        event.acceptProposedAction()
        if paths:
            self.add_dropped(paths)
        else:
            self._new_reading()
            self.source['text'].setChecked(True)
            self.paste_edit.setPlainText(event.mimeData().text())
            self._open_text()

    def _add_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, 'Choose pictures with QR codes', QR_DIR if os.path.isdir(QR_DIR) else APP_DIR,
            'Pictures (*.png *.jpg *.jpeg *.bmp *.webp *.tif *.tiff *.gif);;All files (*)')
        if paths:
            self._start(paths)

    def _add_folder(self):
        folder = QFileDialog.getExistingDirectory(
            self, 'Choose a folder of pictures', QR_DIR if os.path.isdir(QR_DIR) else APP_DIR)
        if not folder:
            return
        try:
            paths = pictures_in_folder(folder)
        except VaultError as e:
            self._log(f'⚠ {e}')
            return
        if not paths:
            self._log('⚠ The folder contains no pictures.')
            return
        self._start(paths)

    def add_dropped(self, paths: list):
        """Files dragged, pasted or chosen: pictures, folders and videos are read as QR codes,
        every other file is opened as an encrypted text or file. The page moves to the right part."""
        pictures, videos, others = [], [], []
        for path in paths:
            if os.path.isdir(path):
                try:
                    pictures.extend(pictures_in_folder(path))
                except VaultError as e:
                    self._log(f'⚠ {e}')
            elif path.lower().endswith(PICTURE_EXTS):
                pictures.append(path)
            elif path.lower().endswith(VIDEO_EXTS):
                videos.append(path)
            else:
                others.append(path)
        if others and not pictures and not videos:
            self._new_reading()
            self.source['text'].setChecked(True)
            self._show_next = True
            read, problems = [], []
            for path in others:
                if self._open_file(path):
                    read.append(os.path.basename(path))
                else:
                    problems.append(self.text_note.text().lstrip('⚠ '))
            if read:
                self._show_done(read, problems)
            elif len(problems) > 1:
                self._text_note('\n'.join('⚠ ' + p for p in problems[:5]), 'error')
            return
        self.source['qr'].setChecked(True)
        if others:
            self._log((f"⚠ {len(others)} file{'s' if len(others) > 1 else ''} not read. Add texts and .fss3 files separately from pictures and"
                       ' videos.'))
        if videos and (pictures or len(videos) > 1):
            self._log('⚠ Add one video at a time.')
            videos = []
        if videos:
            self.start_video(videos[0])
        elif pictures:
            self._start(pictures)
        else:
            self._log('⚠ No pictures found.')

    def _add_video(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Choose a video with an animated QR', QR_DIR if os.path.isdir(QR_DIR) else APP_DIR,
            'Videos (' + ' '.join('*' + e for e in VIDEO_EXTS) + ');;All files (*)')
        if path:
            self.start_video(path)

    def start_video(self, path: str):
        if self._thread is not None:
            self._log('⚠ Wait until the current reading is complete.')
            return
        if not readers_available():
            self._log('⚠ No QR reader is installed.')
            return
        self._new_reading()
        self._problems = []
        self._read_names = []
        self._video_name = os.path.basename(path)
        self._video_done = 0
        self._show_next = True
        self._log(f"Reading {self._video_name}")
        self.progress.setRange(0, 0)
        self.progress.setVisible(True)
        self._worker = VideoDecodeWorker(path)
        self._thread = QThread(self)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._video_progress)
        self._worker.payloads.connect(self._video_payloads)
        self._worker.failed.connect(self._video_failed)
        self._worker.finished.connect(self._video_finished)
        self._thread.start()

    def _video_progress(self, frames: int, total: int):
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(min(frames, total))

    def _video_payloads(self, texts: list):
        if self._discard:
            return
        for text in texts:
            ev = self.assembler.add(text)
            kind = ev['event']
            if kind in ('complete', 'text'):
                self._video_done += 1
                self._log(f"✓ {self._video_name}. "
                          + ('Text read.' if kind == 'text' else 'Set complete.'))
                self._read_names = [self._video_name]
                self._add_item(ev['item'], self._video_name)
            elif kind == 'part' and not ev.get('fountain'):
                self._log(f"✓ {self._video_name}. Part {self._part_no(text)} of {ev['total']}.")
            elif kind == 'invalid':
                self._log(f"⚠ {self._video_name}. {ev.get('reason', 'This is not a QRVaultLink code.')}")
                log_operation('QR decode', 'video', 'error', '', log_reason(ev.get('reason', '')))
        self._update_sets()
        if self._video_done and not self.assembler.incomplete() and self._worker is not None:
            self._worker.stop()          # everything in the video is complete: no need to go on

    def _video_failed(self, message: str):
        if self._discard:
            return
        self._log(f"⚠ {self._video_name}. {message}")
        log_operation('QR decode', 'video', 'error', '', log_reason(message))

    def _video_finished(self, frames: int, found: int):
        if self._discard:
            pass
        elif not found and frames:
            self._log(f"✗ {self._video_name}. No QR code found in {frames} frames.")
        elif frames:
            pending = self.assembler.incomplete()
            self._log(f"{self._video_name}. {frames} frames read, {found} with a QR code."
                      + (' The animated QR is not complete. Add another video or film it for longer.' if pending and not self._video_done else ''))
        self._finished()

    def _start(self, paths: list):
        if not readers_available():
            self._log('⚠ No QR reader is installed.')
            return
        if self._thread is not None:
            self._queue.extend(paths)
            return
        self._new_reading()
        self._problems = []
        self._read_names = []
        self._show_next = True
        self.progress.setRange(0, len(paths))
        self.progress.setValue(0)
        self.progress.setVisible(True)
        self._worker = DecodeWorker(paths)
        self._thread = QThread(self)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.picture_done.connect(self._picture_done)
        self._worker.finished.connect(self._finished)
        self._thread.start()

    def _picture_done(self, path: str, payloads: list, error: str):
        if self._discard:
            return
        self.progress.setValue(self.progress.value() + 1)
        name = os.path.basename(path)
        if error:
            self._log(f"⚠ {name}. {error}")
            self._problems.append(f'{name}. {error}')
            log_operation('QR decode', 'picture', 'error', '', log_reason(error))
            return
        if not payloads:
            self._log(f"✗ {name}. No QR code found.")
            self._problems.append(f'{name}. No QR code found.')
            return
        self._read_names.append(name)
        for text in payloads:
            ev = self.assembler.add(text)
            kind = ev['event']
            if kind == 'part':
                self._log(f"✓ {name}. Part {self._part_no(text)} of {ev['total']}.")
            elif kind == 'complete':
                self._log(f"✓ {name}. Last part read, the set is complete.")
                self._add_item(ev['item'], name)
            elif kind == 'text':
                self._log(f"✓ {name}. Text read.")
                self._add_item(ev['item'], name)
            elif kind == 'duplicate':
                self._log(f"{name}. Already read.")
            else:
                reason = f"{name}. {ev.get('reason', 'This is not a QRVaultLink code.')}"
                self._log('⚠ ' + reason)
                self._problems.append(reason)
                log_operation('QR decode', 'set', 'error', '', log_reason(ev.get('reason', '')))
        self._update_sets()

    @staticmethod
    def _part_no(text: str) -> str:
        meta = _parse_header(text)
        return str(meta['_i']) if meta else '?'

    def _finished(self):
        self._thread.quit()
        self._thread.wait(3000)
        self._thread = None
        self._worker = None
        self._discard = False
        self.progress.setVisible(False)
        if self._queue:
            queued, self._queue = self._queue, []
            self._start(queued)
        elif self.contents.count and not self.assembler.incomplete():
            self._show_done(self._read_names, self._problems)

    def _update_sets(self):
        lines = []
        for s in self.assembler.incomplete():
            if s.get('fountain'):
                lines.append(f"Animated QR, {ALG_TITLES.get(s['alg'], '?')}. {100 * s['have'] // s['total']} % received.")
                continue
            missing = ', '.join(str(n) for n in s['missing'][:20])
            if len(s['missing']) > 20:
                missing += '…'
            lines.append(f"Incomplete set, {ALG_TITLES.get(s['alg'], '?')}. {s['have']} of {s['total']} parts read. Still missing: {missing}")
        self.sets_label.setText('\n'.join(lines))
        _set_state(self.sets_label, 'weak' if lines else '')
        self.sets_label.setVisible(bool(lines))

    def _add_item(self, item: dict, source: str = ''):
        log_operation('QR decode', f'set ({ALG_SUFFIX.get(item["alg"], "?")})', 'ok', '', 'complete')
        show, self._show_next = self._show_next, False     # the first content of a reading opens at once
        self.contents.add(item, source, show)

    def _log(self, line: str):
        self.log_view.appendPlainText(line)

    def reset(self, keep_section: bool = False):
        if self._worker is not None:
            self._discard = True      # a reading still running adds nothing to the emptied page
            self._worker.stop()
        self._queue = []
        self.assembler = Assembler()
        self._clear_text()
        if not keep_section:
            self.source['qr'].setChecked(True)
        self._show_next = True
        self.input_area.setVisible(True)
        self.done_bar.setVisible(False)
        self.log_view.clear()
        self.sets_label.setVisible(False)
        self.contents.clear()

    def clear_secrets(self):
        self.open_card.aes.clear()

    def shutdown(self):
        if self._worker is not None:
            self._worker.stop()
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(5000)


# ---------------------------------------------------------------------------
# PNG: messages hidden in pictures
# ---------------------------------------------------------------------------

class PngPanel(QWidget):
    MESSAGE_OR_FILE = 'Each picture contains a message or a file.'

    def __init__(self, parent=None):
        super().__init__(parent)
        self._secret_file = None
        self._capacity = 0
        self._reveal_item = None
        root = _panel_root(self, 'PNG',
                           'Hide a message or a small file in a picture, or reveal hidden content.')
        root.addWidget(_label(SEND_AS_DOCUMENT, state='weak'))
        root.addWidget(_label(UNRECOVERABLE_WARNING, state='weak'))
        root.addWidget(collapsible_note(
            'Hide\n'
            '1. Choose a cover picture. The program creates a copy and never changes the '
            'original.\n'
            '2. Enter a message or load a file up to 2 MB. Each picture contains one or the '
            'other.\n'
            '3. Choose a password and press Create the picture. The result is saved in the png '
            'folder and can be renamed.\n'
            '\n'
            'Reveal\n'
            '1. Choose the original PNG file, not a screenshot or a preview. The program checks '
            'at once whether it contains hidden content.\n'
            '2. Enter the password and press Open.\n'
            '\n'
            'Security\n'
            '• The hidden content is always encrypted. Hiding it avoids attention, while the '
            'password protects it.\n'
            '• A larger picture leaves fewer traces. Use one that is much larger than the '
            'content.\n'
            '• Camera model, date and GPS position are not copied from the original picture.\n'
            '\n'
            'Delivery\n'
            '• Send the picture as a document. In WhatsApp choose Attach and then Document.\n'
            '• Resizing, editing or converting it to JPG destroys the hidden content.'))
        _g, self.tabs = _toggle_group(self, root, (('hide', 'Hide'), ('reveal', 'Reveal')))
        self.hide_card = self._build_hide()
        self.reveal_card = self._build_reveal()
        root.addWidget(self.hide_card)
        root.addWidget(self.reveal_card)
        self.status = StatusStrip()
        root.addWidget(self.status)
        self.clear_all_button = add_clear_all(
            root, self._clear_all, 'the pictures, the content, the password and the results')
        root.addStretch(1)
        self.tabs['hide'].toggled.connect(lambda c: c and self._show_tab('hide'))
        self.tabs['reveal'].toggled.connect(lambda c: c and self._show_tab('reveal'))
        self.tabs['hide'].setChecked(True)
        self._show_tab('hide')

    # ================================================================ Hide
    def _build_hide(self) -> QFrame:
        card, lay = _card()
        lay.addWidget(_label('1. Cover picture', 'cardTitle'))
        lay.addWidget(_label('PNG, JPG or BMP. The original is never changed.'))
        self.cover_pick = FilePickRow('Choose the cover picture',
                                      'Pictures (*.png *.jpg *.jpeg *.bmp *.webp);;All files (*)')
        self.cover_pick.changed = self._cover_changed
        lay.addWidget(self.cover_pick)
        self.cover_note = _label('')
        self.cover_note.setVisible(False)
        lay.addWidget(self.cover_note)

        lay.addWidget(_label('2. What to hide', 'cardTitle'))
        _g, self.what = _toggle_group(self, lay, (('text', 'A message'), ('file', 'A file')))
        self.what_note = _label(self.MESSAGE_OR_FILE)
        lay.addWidget(self.what_note)
        self.msg_edit = TextDropEdit(self._files_dropped)
        self.msg_edit.setPlaceholderText('Type or paste a message, or drag a file here')
        self.msg_edit.setMinimumHeight(80)
        self.msg_edit.setMaximumHeight(130)
        self.msg_edit.textChanged.connect(self._update_estimate)
        self.msg_page = QWidget()
        p = QVBoxLayout(self.msg_page)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(self.msg_edit)
        clear_message = QPushButton('Clear')
        clear_message.clicked.connect(self.msg_edit.clear)
        p.addLayout(_right_row(clear_message))
        lay.addWidget(self.msg_page)
        self.file_page = QWidget()
        p = QVBoxLayout(self.file_page)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(_label('Up to 2 MB.'))
        self.file_pick = FilePickRow('Choose the file to hide', 'All files (*)')
        self.file_pick.changed = self._file_changed
        p.addWidget(self.file_pick)
        self.file_note = _label('')
        self.file_note.setVisible(False)
        p.addWidget(self.file_note)
        lay.addWidget(self.file_page)

        lay.addWidget(_label('3. Encryption', 'cardTitle'))
        _g, self.enc = _toggle_group(self, lay, (('A', 'Password (AES)'),))
        self.aes_fields = AesFields()
        lay.addWidget(self.aes_fields)
        self.estimate = _label('')
        self.estimate.setVisible(False)
        lay.addWidget(self.estimate)
        self.hide_button = QPushButton('Create the picture')
        self.hide_button.setObjectName('primaryButton')
        self.hide_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.hide_button.clicked.connect(self._do_hide)
        lay.addWidget(self.hide_button)
        lay.addWidget(_label('The picture is saved in the png folder.'))
        open_png = QPushButton('Open png folder')
        open_png.clicked.connect(lambda: open_folder(PNG_DIR))
        lay.addLayout(_right_row(open_png))

        for b in self.what.values():
            b.toggled.connect(lambda c: c and self._what_changed())
        for b in self.enc.values():
            b.toggled.connect(lambda c: c and self._enc_changed())
        self.what['text'].setChecked(True)
        self.enc['A'].setChecked(True)
        self._what_changed()
        self._enc_changed()
        return card

    def _mode(self, group: dict) -> str:
        return next((k for k, b in group.items() if b.isChecked()), next(iter(group)))

    def _what_changed(self):
        text = self._mode(self.what) == 'text'
        self.msg_page.setVisible(text)
        self.file_page.setVisible(not text)
        self._note(self.MESSAGE_OR_FILE)
        self._update_estimate()

    def _note(self, text: str, state: str = ''):
        self.what_note.setText(text)
        _set_state(self.what_note, state)

    def _files_dropped(self, paths: list):
        """A file dragged or pasted on the message box: it is loaded in 'A file', the message stays."""
        try:
            path = single_file(paths)
        except VaultError as e:
            self._note(f'⚠ {e}', 'error')
            return
        self.what['file'].setChecked(True)
        self.file_pick.set_path(path)
        if self._secret_file and self.msg_edit.toPlainText().strip():
            self._note('File selected. Your message is still available in A message.', 'ok')

    def _enc_changed(self):
        alg = self._mode(self.enc)
        self.aes_fields.setVisible(alg == 'A')
        self._update_estimate()

    def _cover_changed(self):
        self.status.clear()
        path = self.cover_pick.path()
        self._capacity = 0
        if not path:
            self.cover_note.setVisible(False)
        else:
            try:
                self._capacity = picture_capacity(path)
                self.cover_note.setText(f'This picture can hide about {human_size(self._capacity)}.')
                _set_state(self.cover_note, '')
            except VaultError as e:
                self.cover_note.setText(f'⚠ {e}')
                _set_state(self.cover_note, 'error')
            self.cover_note.setVisible(True)
        self._update_estimate()

    def _file_changed(self):
        self.status.clear()
        self._secret_file = None
        path = self.file_pick.path()
        if not path:
            self.file_note.setVisible(False)
        else:
            try:
                self._secret_file = read_input_file(path, MAX_SECRET_BYTES)
                name, data = self._secret_file
                notes = [f"{human_size(len(data))}. The file will be hidden with the name “{name}”."]
                warn = risky_file_note(name)
                if warn:
                    notes.append('⚠ ' + warn)
                if private_key_unprotected(data):
                    notes.append('⚠ ' + UNPROTECTED_KEY_MESSAGE)
                self.file_note.setText('\n'.join(notes))
                _set_state(self.file_note, 'weak' if warn or private_key_unprotected(data) else '')
            except VaultError as e:
                self.file_note.setText(f'⚠ {e}')
                _set_state(self.file_note, 'error')
            self.file_note.setVisible(True)
        self._update_estimate()

    def _payload(self) -> tuple:
        """(payload bytes, payload type, raw data) of what is to be hidden."""
        if self._mode(self.what) == 'text':
            text = self.msg_edit.toPlainText()
            if len(text) > MAX_MESSAGE_CHARS:
                raise VaultError(f"The message is too long. The limit is {MAX_MESSAGE_CHARS:,} characters.")
            data = text.encode('utf-8')
            return data, PAYLOAD_TEXT, data
        if not self._secret_file:
            return b'', PAYLOAD_FILE, b''
        name, data = self._secret_file
        return name.encode('utf-8') + b'\x00' + data, PAYLOAD_FILE, data

    def _update_estimate(self, *_):
        if not hasattr(self, 'estimate'):
            return
        try:
            payload, _t, _d = self._payload()
        except VaultError:
            payload = b''
        if not payload or not self._capacity:
            self.estimate.setVisible(False)
            return
        need = len(payload) + FSS3_OVERHEAD
        if need > self._capacity:
            self.estimate.setText((f"⚠ The content needs about {human_size(need)} and the picture can hold about {human_size(self._capacity)}. Choose a "
                                   'larger picture.'))
            _set_state(self.estimate, 'error')
        else:
            msg = f"The content uses about {human_size(need)} of the {human_size(self._capacity)} available."
            if need / self._capacity > 0.25:
                msg += ' A larger picture hides it better.'
            self.estimate.setText(msg)
            _set_state(self.estimate, '')
        self.estimate.setVisible(True)

    def _do_hide(self):
        self.status.clear()
        alg = self._mode(self.enc)
        kind = self._mode(self.what)
        fingerprint = ''
        try:
            cover = self.cover_pick.path()
            if not cover:
                raise VaultError('Choose a cover picture first.')
            payload, ptype, raw = self._payload()
            if not raw:
                raise VaultError('Enter a message first.'
                                 if kind == 'text' else 'Choose a file first.')
            if private_key_unprotected(raw):
                raise VaultError(UNPROTECTED_KEY_MESSAGE)
            password = self.aes_fields.checked_password()
            if not self.aes_fields.confirm_weak(self):
                return
            blob = fss3_encrypt(payload, CONTENT_TEXT if ptype == PAYLOAD_TEXT else CONTENT_FILE,
                                password, self.aes_fields.kind())
        except VaultError as e:
            self.status.show_error('Cannot create the picture', str(e))
            log_operation('PNG hide', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', log_reason(str(e)))
            return
        try:
            ensure_private_directory(PNG_DIR)
            stem = file_stem(os.path.basename(cover))
            out = unique_path(PNG_DIR, f'{stem}_x_{timestamp()}.png')
            self.status.show_info('Creating the picture')
            QApplication.processEvents()
            png = hide_in_picture(cover, blob)
            write_atomic(out, png)
        except VaultError as e:
            self.status.show_error('Cannot create the picture', str(e))
            log_operation('PNG hide', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', log_reason(str(e)))
            return
        except (OSError, ValueError) as e:
            self.status.show_error('Cannot save the picture', str(e))
            log_operation('PNG hide', f'{kind} ({ALG_SUFFIX[alg]})', 'error', '', 'file write error')
            return
        self.aes_fields.clear()
        self.status.show_success('Picture created',
                                 (f"The picture contains your encrypted {'message' if kind == 'text' else 'file'}.\n"
                                  'Saved in\n'
                                  f"{out}\n"
                                  '\n'
                                  f"{SEND_AS_DOCUMENT}"))
        log_operation('PNG hide', f'{kind} ({ALG_SUFFIX[alg]})', 'ok', fingerprint, '')

    # ================================================================ Reveal
    def _build_reveal(self) -> QFrame:
        card, lay = _card()
        lay.addWidget(_label('Picture to read', 'cardTitle'))
        self.reveal_pick = FilePickRow('Choose the picture', 'PNG picture (*.png);;All files (*)')
        self.reveal_pick.changed = self._reveal_chosen
        lay.addWidget(self.reveal_pick)
        self.reveal_info = _label('')
        self.reveal_info.setVisible(False)
        lay.addWidget(self.reveal_info)
        self.reveal_open = OpenItemCard('PNG reveal')
        self.reveal_open.setObjectName('cardPage')
        lay.addWidget(self.reveal_open)
        return card

    def _reveal_chosen(self):
        self.status.clear()
        self.reveal_open.clear()
        path = self.reveal_pick.path()
        if not path:
            self.reveal_info.setVisible(False)
            return
        try:
            blob = reveal_from_picture(path)
            encrypted_kind(blob)
        except VaultError as e:
            self.reveal_info.setText(f'⚠ {e}')
            _set_state(self.reveal_info, 'error')
            self.reveal_info.setVisible(True)
            log_operation('PNG reveal', 'picture', 'error', '', log_reason(str(e)))
            return
        self.reveal_info.setText('✓ Hidden content found.')
        _set_state(self.reveal_info, 'ok')
        self.reveal_info.setVisible(True)
        item = {'version': 2, 'alg': 'A', 'kind': 'encrypted',
                'name': '', 'data': blob, 'readable': False}
        self.reveal_open.set_item(item)

    # ================================================================ helpers
    def _show_tab(self, key: str):
        self.status.clear()
        self.hide_card.setVisible(key == 'hide')
        self.reveal_card.setVisible(key == 'reveal')

    def _clear_all(self):
        """Empties Hide and Reveal: pictures, message, file, passwords and results. The files
        already saved in the png and received folders stay there."""
        self.cover_pick.clear()
        self.msg_edit.clear()
        self.file_pick.clear()
        self.aes_fields.clear()
        self.reveal_pick.clear()
        self.reveal_open.clear()
        self.status.clear()
        self._note(self.MESSAGE_OR_FILE)

    def clear_secrets(self):
        self.aes_fields.clear()
        self.reveal_open.aes.clear()




# ---------------------------------------------------------------------------
# Full-screen viewer: shows a QR set one code at a time to a webcam
# ---------------------------------------------------------------------------

SLIDESHOW_SECONDS = 3


def _setup_viewer_window(dialog: QDialog):
    """A normal, resizable window with minimise/maximise buttons (not a frameless full screen):
    on any screen it can be made smaller and its buttons stay reachable."""
    dialog.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowMinMaxButtonsHint
                          | Qt.WindowType.WindowCloseButtonHint)
    dialog.setMinimumSize(420, 420)
    full = QPushButton('Full screen (F11)')
    full.setCheckable(True)

    def toggled(on: bool):
        full.setText('Exit full screen (F11)' if on else 'Full screen (F11)')
        if on:
            dialog.showFullScreen()
        else:
            dialog.showNormal()
            dialog.showMaximized()
    full.toggled.connect(toggled)
    return full


class QrSlideshow(QDialog):
    """White full-screen window with one QR code at a time, as large as the screen
    allows. Next/Previous with the arrows or the space bar; automatic advance optional."""

    def __init__(self, files: list, start: int = 0, parent=None):
        super().__init__(parent)
        self.setObjectName('slideshow')
        self.setWindowTitle('QRVaultLink   Full screen')
        self._files = files
        self._index = max(0, min(start, len(files) - 1))
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        self.full_button = _setup_viewer_window(self)
        self._top_row = QHBoxLayout()
        root.addLayout(self._top_row)
        self.picture = QLabel()
        self.picture.setObjectName('slidePicture')
        self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # The code is scaled to the space available; it must never push the window or be cut.
        self.picture.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Ignored)
        self.picture.setMinimumSize(100, 100)
        root.addWidget(self.picture, 1)
        self.caption = QLabel('')
        self.caption.setTextFormat(Qt.TextFormat.PlainText)
        self.caption.setObjectName('slideCaption')
        self.caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(self.caption)
        self.prev_button = QPushButton('◀ Previous')
        self.prev_button.clicked.connect(lambda: self._go(self._index - 1))
        self.next_button = QPushButton('Next ▶')
        self.next_button.clicked.connect(lambda: self._go(self._index + 1))
        self.auto_button = QPushButton(f"Automatic, every {SLIDESHOW_SECONDS} seconds")
        self.auto_button.setCheckable(True)
        self.auto_button.toggled.connect(self._auto_toggled)
        close_button = QPushButton('Close (Esc)')
        close_button.clicked.connect(self.close)
        row = self._top_row
        row.addStretch(1)
        for b in (self.prev_button, self.next_button, self.auto_button, self.full_button, close_button):
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            row.addWidget(b)
        row.addStretch(1)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._advance)

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, lambda: self._go(self._index))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._go(self._index)

    def _go(self, index: int):
        if not self._files:
            return
        self._index = max(0, min(index, len(self._files) - 1))
        pix = QPixmap(self._files[self._index])
        area = self.picture.contentsRect()
        side = max(100, min(area.width(), area.height()) - 8)
        if not pix.isNull():
            pix = pix.scaled(side, side, Qt.AspectRatioMode.KeepAspectRatio,
                             Qt.TransformationMode.FastTransformation)   # sharp module edges
        self.picture.setPixmap(pix)
        self.caption.setText(f'{self._index + 1}/{len(self._files)}')
        self.prev_button.setEnabled(self._index > 0)
        self.next_button.setEnabled(self._index < len(self._files) - 1)

    def _advance(self):
        self._go(0 if self._index >= len(self._files) - 1 else self._index + 1)

    def _auto_toggled(self, on: bool):
        if on:
            self._timer.start(SLIDESHOW_SECONDS * 1000)
        else:
            self._timer.stop()

    def keyPressEvent(self, event):
        key = event.key()
        if key in (Qt.Key.Key_Right, Qt.Key.Key_Space, Qt.Key.Key_PageDown, Qt.Key.Key_Down):
            self._go(self._index + 1)
        elif key in (Qt.Key.Key_Left, Qt.Key.Key_PageUp, Qt.Key.Key_Up, Qt.Key.Key_Backspace):
            self._go(self._index - 1)
        elif key == Qt.Key.Key_A:
            self.auto_button.toggle()
        elif key == Qt.Key.Key_F11:
            self.full_button.toggle()
        else:
            super().keyPressEvent(event)

    def hideEvent(self, event):
        self._timer.stop()               # Esc, Close or the window button
        self.auto_button.setChecked(False)
        super().hideEvent(event)


# ---------------------------------------------------------------------------
# Animated QR (fountain code) shown full screen
# ---------------------------------------------------------------------------

class AnimatedQrWindow(QDialog):
    """One code on a white full screen, changing several times a second. It repeats
    with new combinations until closed, so the receiver can start at any moment."""

    ANIMATION_MASK = 2          # a fixed QR mask: drawing each frame is four times faster

    def __init__(self, encoder, parent=None):
        super().__init__(parent)
        self.setObjectName('slideshow')
        self.setWindowTitle('QRVaultLink   Animated QR')
        self._encoder = encoder
        self._seq = 0
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        self.full_button = _setup_viewer_window(self)
        self._top_row = QHBoxLayout()
        root.addLayout(self._top_row)
        self.picture = QLabel()
        self.picture.setObjectName('slidePicture')
        self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # The code is scaled to the space available; it must never push the window or be cut.
        self.picture.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Ignored)
        self.picture.setMinimumSize(100, 100)
        root.addWidget(self.picture, 1)
        self.caption = QLabel('')
        self.caption.setTextFormat(Qt.TextFormat.PlainText)
        self.caption.setObjectName('slideCaption')
        self.caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(self.caption)
        hint = QLabel(('Keep the animation running until the receiver has read it all. Missed frames '
                       'do not matter.'))
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setWordWrap(True)
        root.addWidget(hint)
        self.speed = QComboBox()
        for fps in ANIMATION_FPS:
            self.speed.addItem(f'{fps} frames per second', fps)
        self.speed.setCurrentIndex(ANIMATION_FPS.index(ANIMATION_DEFAULT_FPS))
        self.speed.currentIndexChanged.connect(self._speed_changed)
        self.pause_button = QPushButton('Pause')
        self.pause_button.setCheckable(True)
        self.pause_button.toggled.connect(self._pause_toggled)
        close_button = QPushButton('Close (Esc)')
        close_button.clicked.connect(self.close)
        row = self._top_row
        row.addStretch(1)
        for w in (self.speed, self.pause_button, self.full_button, close_button):
            w.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            row.addWidget(w)
        row.addStretch(1)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._next_frame)

    def fps(self) -> int:
        return int(self.speed.currentData())

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self._next_frame)
        self._timer.start(1000 // self.fps())

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    def _speed_changed(self):
        if self._timer.isActive():
            self._timer.start(1000 // self.fps())

    def _pause_toggled(self, paused: bool):
        self.pause_button.setText('Resume' if paused else 'Pause')
        if paused:
            self._timer.stop()
        else:
            self._timer.start(1000 // self.fps())

    def _next_frame(self):
        text = self._encoder.frame_text(self._seq)
        image = render_qr_image(text, PROFILES['animated']['ecc'], 4, '', mask=self.ANIMATION_MASK)
        area = self.picture.contentsRect()
        side = max(100, min(area.width(), area.height()) - 8)
        self.picture.setPixmap(QPixmap.fromImage(image).scaled(
            side, side, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.FastTransformation))
        self._seq += 1
        rounds = self._seq / max(1, self._encoder.frames_needed())
        self.caption.setText(f"Animated QR   frame {self._seq}   {self.fps()} per second"
                             + ('   first round complete' if rounds >= 1 else ''))

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Space:
            self.pause_button.toggle()
        elif event.key() == Qt.Key.Key_F11:
            self.full_button.toggle()
        else:
            super().keyPressEvent(event)


# ---------------------------------------------------------------------------
# Webcam
# ---------------------------------------------------------------------------
#
# Frames are read with OpenCV in a worker thread, shown as a live preview and
# searched for QR codes. Nothing from the camera is ever saved: only the decoded
# content of complete sets, and only when the user opens it.

CAMERA_COUNT = 4                 # choices offered: Camera 1 .. Camera 4
CAMERA_WIDTH, CAMERA_HEIGHT = 1920, 1080
PREVIEW_INTERVAL = 1 / 15        # seconds between preview frames sent to the window


def camera_available() -> Optional[str]:
    """None if the webcam can be used, otherwise what is missing."""
    if cv2 is None:
        return 'The webcam needs OpenCV. Install it with:  pip install opencv-python'
    return None


class CameraWorker(QObject):
    frame_ready = Signal(QImage)
    decoded = Signal(list)
    opened = Signal(str)
    failed = Signal(str)
    finished = Signal()

    def __init__(self, source):
        """source: a camera number, or (for tests) the path of a video file."""
        super().__init__()
        self._source = source
        self._stop = False

    def stop(self):
        self._stop = True

    def _open(self):
        if isinstance(self._source, str):
            return cv2.VideoCapture(self._source)
        attempts = [cv2.CAP_DSHOW, cv2.CAP_ANY] if IS_WINDOWS else [cv2.CAP_ANY]
        for backend in attempts:
            cap = cv2.VideoCapture(self._source, backend)
            if cap is not None and cap.isOpened():
                cap.set(cv2.CAP_PROP_FRAME_WIDTH, CAMERA_WIDTH)
                cap.set(cv2.CAP_PROP_FRAME_HEIGHT, CAMERA_HEIGHT)
                try:
                    cap.set(cv2.CAP_PROP_AUTOFOCUS, 1)
                except Exception:
                    pass
                return cap
            if cap is not None:
                cap.release()
        return None

    def run(self):
        import time
        cap = None
        try:
            cap = self._open()
            if cap is None or not cap.isOpened():
                self.failed.emit(('The camera cannot be opened. Check that it is connected, allowed in the '
                                  'privacy settings and not used by another program.'))
                return
            w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            self.opened.emit(f'{w}×{h}' if w and h else '')
            misses, last_preview, recent = 0, 0.0, []
            while not self._stop:
                ok, frame = cap.read()
                if not ok or frame is None:
                    if isinstance(self._source, str):
                        break                          # end of a test video
                    misses += 1
                    if misses > 60:
                        self.failed.emit('The camera stopped sending pictures.')
                        return
                    time.sleep(0.05)
                    continue
                misses = 0
                now = time.monotonic()
                if now - last_preview >= PREVIEW_INTERVAL:
                    last_preview = now
                    rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                    hh, ww, _ = rgb.shape
                    self.frame_ready.emit(QImage(rgb.data, ww, hh, ww * 3,
                                                 QImage.Format.Format_RGB888).copy())
                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                texts = decode_frame(gray)
                fresh = [t for t in texts if t not in recent]
                if fresh:
                    recent = (recent + fresh)[-20:]    # the same code stays in view for many frames
                    self.decoded.emit(fresh)
        except Exception as e:
            self.failed.emit(f"Camera error. {e}")
        finally:
            if cap is not None:
                cap.release()
            self.finished.emit()


def mirror_horizontally(image: QImage) -> QImage:
    """Left-right mirror. Qt 6.9+ replaced mirrored() with flipped(); older Qt has only
    mirrored(). Using the right one avoids the DeprecationWarning."""
    if hasattr(image, 'flipped'):
        return image.flipped(Qt.Orientation.Horizontal)
    return image.mirrored(True, False)


class WebcamPanel(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.assembler = Assembler()
        self._thread = None
        self._worker = None
        self._discard = False
        self._completed = False
        root = _panel_root(self, 'Webcam',
                           'Read QR codes with the webcam, from another screen or from paper.')
        problem = camera_available()
        if problem:
            root.addWidget(_label('⚠ ' + problem, state='error'))
        root.addWidget(collapsible_note(
            ('Reading\n'
             '1. Choose the camera and press Start.\n'
             '2. Show the codes one at a time. The page confirms each part and lists those '
             'still missing. Keep an animated QR in view until it reaches 100 %.\n'
             '3. When the set is complete the camera stops. If it is protected, '
             'enter the password and press Open.\n'
             '\n'
             'Quality\n'
             '• The code should fill most of the picture, flat and in focus. Avoid '
             'reflections and raise the brightness of the screen that shows it.\n'
             '• A camera with a resolution of 1280 × 720 or higher gives the best results.\n'
             '• Print or scan codes are too fine for most webcams. Read them in Decode QR.\n'
             '\n'
             'Privacy\n'
             'Camera images are analysed in memory and are never saved. The camera stops '
             'when you leave this page.')))

        card, lay = _card()
        lay.addWidget(_label('Camera', 'cardTitle'))
        row = QHBoxLayout()
        self.camera_combo = QComboBox()
        for n in range(CAMERA_COUNT):
            self.camera_combo.addItem(f'Camera {n + 1}', n)
        row.addWidget(self.camera_combo, 1)
        self.start_button = QPushButton('Start')
        self.start_button.setObjectName('primaryButton')
        self.start_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_button.clicked.connect(self.start)
        self.stop_button = QPushButton('Stop')
        self.stop_button.clicked.connect(self.stop)
        self.stop_button.setEnabled(False)
        row.addWidget(self.stop_button)
        row.addWidget(self.start_button)
        lay.addLayout(row)
        self.mirror_check = QCheckBox('Mirror the preview')
        self.mirror_check.setChecked(True)
        lay.addWidget(self.mirror_check)
        self.auto_stop_check = QCheckBox('Stop the camera when a set is complete')
        self.auto_stop_check.setChecked(True)
        lay.addWidget(self.auto_stop_check)
        self.preview = QLabel('The camera is off.')
        self.preview.setObjectName('cameraPreview')
        self.preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview.setMinimumHeight(300)
        lay.addWidget(self.preview)
        self.state_label = _label('')
        self.state_label.setVisible(False)
        lay.addWidget(self.state_label)
        self.receive_bar = QProgressBar()
        self.receive_bar.setVisible(False)
        lay.addWidget(self.receive_bar)
        self.sets_label = _label('')
        self.sets_label.setVisible(False)
        lay.addWidget(self.sets_label)
        root.addWidget(card)

        self.open_card = OpenItemCard('QR webcam')
        self.contents = ContentList(self.open_card)
        root.addWidget(self.contents)
        root.addWidget(self.open_card)
        self.clear_all_button = add_clear_all(
            root, self.reset, 'the QR codes read, the password and the content')
        root.addStretch(1)
        if problem:
            self.start_button.setEnabled(False)

    # --------------------------------------------------------------- camera
    def busy(self) -> bool:
        return self._thread is not None

    def start(self, source=None):
        if self.busy() or camera_available():
            return
        if source is None or isinstance(source, bool):
            source = self.camera_combo.currentData()
        if self.contents.count and not self.assembler.incomplete():
            self.reset()                    # a new reading replaces a complete one
        self.preview.setVisible(True)
        self._state('Opening the camera', '')
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.camera_combo.setEnabled(False)
        self._discard = False
        self._completed = False      # something was read in full since the camera was started
        self._worker = CameraWorker(source)
        self._thread = QThread(self)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.frame_ready.connect(self._show_frame)
        self._worker.decoded.connect(self._decoded)
        self._worker.opened.connect(self._opened)
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(self._finished)
        self._thread.start()
        log_operation('Webcam', 'camera', 'started', '', '')

    def stop(self):
        if self._worker is not None:
            self._worker.stop()

    def _opened(self, size: str):
        self._state('Show a QR code to the camera.' + (f" Resolution {size}." if size else ''), '')

    def _failed(self, message: str):
        self._state('⚠ ' + message, 'error')
        log_operation('Webcam', 'camera', 'error', '', 'camera error')

    def _finished(self):
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(3000)
        self._thread = None
        self._worker = None
        self.start_button.setEnabled(camera_available() is None)
        self.stop_button.setEnabled(False)
        self.camera_combo.setEnabled(True)
        self.preview.clear()
        self.preview.setText('The camera is off.')
        if self._completed and not self._discard:
            self._state('✓ Reading complete. Press Start to read another code.', 'ok')
            self.preview.setVisible(False)      # room for the password and the content
        elif self.state_label.property('state') != 'error':
            self._state('The camera is off.', '')

    def _show_frame(self, image: QImage):
        if self.mirror_check.isChecked():
            image = mirror_horizontally(image)
        width = max(320, self.preview.width())
        pix = QPixmap.fromImage(image).scaled(width, max(240, min(540, int(width * 9 / 16))),
                                              Qt.AspectRatioMode.KeepAspectRatio,
                                              Qt.TransformationMode.SmoothTransformation)
        self.preview.setPixmap(pix)

    # ---------------------------------------------------------------- codes
    def _decoded(self, texts: list):
        if self._discard:
            return
        for text in texts:
            ev = self.assembler.add(text)
            kind = ev['event']
            if kind == 'part' and ev.get('fountain'):
                self.receive_bar.setRange(0, ev['total'])
                self.receive_bar.setValue(ev['have'])
                self.receive_bar.setVisible(True)
                self._state(f"Reading the animated QR. {100 * ev['have'] // ev['total']} % received. Keep the code in view.", 'ok')
            elif kind == 'part':
                meta = _parse_header(text)
                n = meta['_i'] if meta else '?'
                self._state(f"✓ Part {n} read. {ev['have']} of {ev['total']} parts complete. Show the next code.", 'ok')
            elif kind == 'complete':
                self._completed = True
                self._state('✓ Set complete.', 'ok')
                self.receive_bar.setVisible(False)
                self._add_item(ev['item'])
            elif kind == 'text':
                self._completed = True
                self._state('✓ Text read.', 'ok')
                self._add_item(ev['item'])
            elif kind == 'duplicate' and 'total' in ev:
                if not ev.get('fountain'):       # a repeated frame of an animation is normal
                    self._state(f"✓ Part already read. {ev['have']} of {ev['total']} parts complete. Show the next code.", 'ok')
            elif kind == 'duplicate' and not self._completed:
                self._state('✓ This code was already read. Show another code.', 'ok')
            elif kind == 'invalid':
                self._state('⚠ ' + ev.get('reason', 'This is not a QRVaultLink code.'), 'error')
                log_operation('QR webcam', 'set', 'error', '', log_reason(ev.get('reason', '')))
        self._update_sets()

    def _update_sets(self):
        lines = []
        for s in self.assembler.incomplete():
            if s.get('fountain'):
                lines.append(f"Animated QR, {ALG_TITLES.get(s['alg'], '?')}. {100 * s['have'] // s['total']} % received.")
                continue
            missing = ', '.join(str(n) for n in s['missing'][:20])
            if len(s['missing']) > 20:
                missing += '…'
            lines.append(f"Incomplete set, {ALG_TITLES.get(s['alg'], '?')}. {s['have']} of {s['total']} parts read. Still missing: {missing}")
        self.sets_label.setText('\n'.join(lines))
        _set_state(self.sets_label, 'weak' if lines else '')
        self.sets_label.setVisible(bool(lines))

    def _add_item(self, item: dict):
        log_operation('QR webcam', f'set ({ALG_SUFFIX.get(item["alg"], "?")})', 'ok', '', 'complete')
        source = '' if self.auto_stop_check.isChecked() else datetime.datetime.now().strftime('Read at %H:%M:%S')
        self.contents.add(item, source, self.contents.count == 0)
        if self.auto_stop_check.isChecked() and not self.assembler.incomplete():
            self.stop()

    def _state(self, text: str, state: str):
        self.state_label.setText(text)
        _set_state(self.state_label, state)
        self.state_label.setVisible(bool(text))

    def reset(self):
        self.preview.setVisible(True)
        if self._worker is not None:
            self._discard = True      # nothing more is added after the page is emptied
            self.stop()
        self.assembler = Assembler()
        self.sets_label.setVisible(False)
        self.receive_bar.setVisible(False)
        self.contents.clear()
        if not self.busy():
            self.state_label.setVisible(False)

    def clear_secrets(self):
        self.open_card.aes.clear()

    def shutdown(self):
        self.stop()
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(5000)

# ---------------------------------------------------------------------------
# Audit log, About
# ---------------------------------------------------------------------------

class AuditLogPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._full_log = ''
        root = _panel_root(self, 'Audit log',
                           ('The log records which operations were performed and when. It never contains '
                            'messages, file names or passwords.'))
        refresh = QPushButton('Refresh')
        refresh.clicked.connect(self.refresh)
        open_logs = QPushButton('Open logs folder')
        open_logs.clicked.connect(lambda: open_folder(LOG_DIR))
        root.addLayout(_right_row(refresh, open_logs))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText('Filter, for example error, QR create or PNG')
        self.filter_edit.textChanged.connect(self._apply_filter)
        root.addWidget(self.filter_edit)
        self.viewer = QPlainTextEdit()
        self.viewer.setReadOnly(True)
        root.addWidget(self.viewer, 1)
        self.refresh()

    def refresh(self):
        self._full_log = get_audit_log()
        self._apply_filter()

    def _apply_filter(self):
        query = self.filter_edit.text().strip().lower()
        if query:
            matches = [l for l in self._full_log.splitlines() if query in l.lower()]
            shown = '\n'.join(matches) if matches else 'No entries match this filter.'
        else:
            shown = self._full_log
        self.viewer.setPlainText(shown)
        bar = self.viewer.verticalScrollBar()
        bar.setValue(bar.maximum())


def _soft_wrap(text: str, every: int = 10) -> str:
    """Zero-width spaces every N characters so a long token (the LNURL) can wrap.
    Display only: the clipboard always gets the real address."""
    return '​'.join(text[i:i + every] for i in range(0, len(text), every))


def credits_qr_pixmap(module_size: int = 4) -> QPixmap:
    quiet = 4
    side = (len(CREDITS_QR_MATRIX) + quiet * 2) * module_size
    image = QImage(side, side, QImage.Format.Format_RGB32)
    image.fill(0xffffffff)
    for row, bits in enumerate(CREDITS_QR_MATRIX):
        for column, bit in enumerate(bits):
            if bit == '1':
                x0 = (column + quiet) * module_size
                y0 = (row + quiet) * module_size
                for y in range(y0, y0 + module_size):
                    for x in range(x0, x0 + module_size):
                        image.setPixel(x, y, 0xff000000)
    return QPixmap.fromImage(image)


class AboutPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        root.addWidget(_label('About', 'panelHeading'))
        root.addWidget(_label(
            '<b>Move texts and small files through QR codes and pictures, without network, cloud or '
            'email. QRVaultLink works together with File Secure Suite and SonarLink.</b>',
            'panelSubheading'))

        root.addWidget(_label('Features', 'cardTitle'))
        root.addWidget(_label(
            '• QR codes for texts and files, with or without a password. Up to 8 KB as fixed codes '
            'and 100 KB as an animated QR\n'
            '• Reading from pictures, scans, photos, videos and the webcam\n'
            '• Encrypted messages and files hidden in PNG pictures\n'
            '• Encrypted content that also opens in File Secure Suite 3 and SonarLink, on computer '
            'and phone', 'fieldNote'))

        root.addWidget(_label('Security', 'cardTitle'))
        root.addWidget(_label(
            '• FSS3 format with Argon2id and AES-256-GCM\n'
            '• Your own password, random characters or a passphrase\n'
            '• A private key is accepted only if it has its own password\n'
            '• QR codes of QRVaultLink 1.0 made with a password can still be read', 'fieldNote'))

        root.addWidget(_label('A note on responsible use', 'cardTitle'))
        root.addWidget(_label(
            ('QRVaultLink is a neutral tool that protects privacy. The person who uses it is'
             ' responsible for how it is used. Please use it responsibly and lawfully. The '
             'software is open source and is provided as it is, without warranty. The author'
             ' accepts no liability for how others choose to use it.'), 'fieldNote'))

        root.addWidget(_label('Open source', 'cardTitle'))
        root.addWidget(_label(
            ('QRVaultLink is available under the MIT licence. Encrypted content uses the '
             'documented FSS3 format of File Secure Suite and can be decrypted independently'
             ' of this program. QR codes are drawn with the QR Code generator of Project '
             'Nayuki, under the MIT licence. Guide, formats and source code are at '
             'github.com/marianopeluso/QRVaultLink'), 'fieldNote'))

        root.addSpacing(10)
        root.addWidget(_label('Support the project', 'cardTitle'))
        root.addWidget(_label(('If you find QRVaultLink useful, you can support the project with a Lightning '
                               'Network donation.'), 'fieldNote'))
        donation_card = QFrame()
        donation_card.setObjectName('card')
        donation_row = QHBoxLayout(donation_card)
        qr = QLabel()
        qr.setPixmap(credits_qr_pixmap(module_size=4))
        donation_row.addWidget(qr, 0, Qt.AlignmentFlag.AlignTop)
        donation_info = QVBoxLayout()
        address = QLabel(_soft_wrap(CREDITS_LNURL))
        address.setObjectName('fingerprint')
        address.setWordWrap(True)
        address.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        donation_info.addWidget(address)
        self.copy_address_button = QPushButton('Copy Lightning address')
        self.copy_address_button.clicked.connect(self._copy_address)
        donation_info.addWidget(self.copy_address_button)
        donation_info.addStretch(1)
        donation_row.addLayout(donation_info, 1)
        root.addWidget(donation_card)
        root.addStretch(1)

    def _copy_address(self):
        QGuiApplication.clipboard().setText(CREDITS_LNURL)
        _flash_button_text(self.copy_address_button, 'Copied')


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"QRVaultLink {APP_VERSION}")
        screen = QGuiApplication.primaryScreen()
        available = screen.availableGeometry() if screen else None
        width = min(1000, int(available.width() * 0.9)) if available else 960
        height = min(820, int(available.height() * 0.9)) if available else 760
        self.resize(max(560, width), max(420, height))
        self.setMinimumSize(560, 420)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)

        sidebar = QWidget()
        sidebar.setObjectName('sidebar')
        sidebar.setMinimumWidth(160)
        sidebar.setMaximumWidth(300)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(16, 24, 16, 16)
        side.setSpacing(6)
        side.addWidget(_label('QRVaultLink', 'appLabel'))
        # The subtitle wraps with the sidebar width: wide = two lines, narrow =
        # 'PRIVATE MESSAGES' / 'AND FILES' / 'VIA QR CODES'. The non-breaking
        # space keeps 'AND FILES' together.
        caption = QVBoxLayout()
        caption.setContentsMargins(0, 0, 0, 0)
        caption.setSpacing(0)
        caption.addWidget(_label('PRIVATE MESSAGES AND\u00a0FILES', 'sidebarCaption'))
        caption.addWidget(_label('VIA QR CODES', 'sidebarCaption'))
        side.addLayout(caption)
        side.addSpacing(20)

        self.create_panel = CreatePanel()
        self.webcam_panel = WebcamPanel()
        self.decode_panel = DecodePanel()
        self.png_panel = PngPanel()
        self.audit_panel = AuditLogPanel()
        self.about_panel = AboutPanel()
        self.stack = QStackedWidget()
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav = {}
        pages = [('Create QR', self.create_panel), ('Decode QR', self.decode_panel),
                 ('Webcam', self.webcam_panel), ('PNG', self.png_panel),
                 ('Audit log', self.audit_panel), ('About', self.about_panel)]
        for name, panel in pages:
            button = QPushButton(name if panel else f'{name}  (next)')
            button.setMinimumHeight(42)
            if panel is None:
                button.setObjectName('navDisabled')
                button.setEnabled(False)
            else:
                button.setObjectName('navItem')
                button.setCheckable(True)
                button.setCursor(Qt.CursorShape.PointingHandCursor)
                page = self._scroll_page(panel)
                self.stack.addWidget(page)
                self.nav_group.addButton(button)
                button.toggled.connect(lambda checked, p=page, n=name: checked and self._show(n, p))
                self.nav[name] = button
            side.addWidget(button)
        self.nav['Create QR'].setChecked(True)
        side.addStretch(1)
        version = _label(f'QRVaultLink {APP_VERSION}\nFSS3 compatible', 'versionLabel')
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addWidget(version)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(sidebar)
        splitter.addWidget(self.stack)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([190, max(370, width - 190)])
        outer.addWidget(splitter, 1)
        _clear_card_backgrounds(self)

    @staticmethod
    def _scroll_page(panel: QWidget) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(panel)
        return scroll

    def _show(self, name: str, page: QWidget):
        # Passwords typed on a page do not stay there when you move to another one.
        for panel_name, panel in (('Create QR', self.create_panel), ('Webcam', self.webcam_panel),
                                  ('Decode QR', self.decode_panel), ('PNG', self.png_panel)):
            if panel_name != name:
                panel.clear_secrets()
        if name != 'Webcam':
            self.webcam_panel.stop()          # the camera never stays on in the background
        if name == 'Audit log':
            self.audit_panel.refresh()
        self.stack.setCurrentWidget(page)

    def closeEvent(self, event):
        self.webcam_panel.shutdown()
        self.decode_panel.shutdown()
        super().closeEvent(event)



# Point sizes avoid invalid font metrics on some Qt platforms.
APP_STYLESHEET = """
QWidget#transparentRow {
    background-color: transparent;
}
QProgressBar#strengthBar {
    border: none;
    border-radius: 3px;
    background-color: #e2e8f0;
    max-height: 6px;
}
QProgressBar#strengthBar::chunk {
    border-radius: 3px;
    background-color: #94a3b8;
}
QProgressBar#strengthBar[level="weak"]::chunk {
    background-color: #dc2626;
}
QProgressBar#strengthBar[level="medium"]::chunk {
    background-color: #d97706;
}
QProgressBar#strengthBar[level="strong"]::chunk {
    background-color: #16a34a;
}
* {
    font-family: "Inter", "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Noto Sans", sans-serif;
    font-size: 10.5pt;
    color: #172033;
}
QMainWindow, QWidget {
    background-color: #f4f7fb;
}
#sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
}
#appLabel {
    background: transparent;
    font-size: 15pt;
    font-weight: 700;
    color: #ffffff;
}
#sidebarCaption {
    background: transparent;
    font-size: 8pt;
    font-weight: 700;
    letter-spacing: 1px;
    color: #7dd3fc;
}
#versionLabel {
    background: transparent;
    font-size: 8.5pt;
    color: #94a3b8;
}
QSplitter::handle {
    background-color: #dbe3ec;
    width: 5px;
}
QSplitter::handle:hover {
    background-color: #60a5fa;
}
QPushButton#navItem, QPushButton#navDisabled {
    text-align: left;
    padding: 10px 14px;
    border-radius: 8px;
    border: none;
    background: transparent;
    color: #cbd5e1;
    font-size: 10.5pt;
    font-weight: 600;
}
QPushButton#navItem:hover {
    background-color: #1e293b;
    color: #ffffff;
}
QPushButton#navItem:checked {
    background-color: #2563eb;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#navDisabled {
    color: #64748b;
}
#panelHeading {
    font-size: 21pt;
    font-weight: 700;
    color: #0f172a;
}
#panelSubheading {
    font-size: 10.5pt;
    color: #64748b;
}
#phaseBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    border-radius: 10px;
    padding: 3px 11px;
    font-size: 9pt;
    font-weight: 700;
}
#fieldLabel {
    font-size: 10pt;
    font-weight: 700;
    color: #334155;
    margin-top: 6px;
}
#fieldNote {
    font-size: 9.5pt;
    color: #64748b;
}
#fieldNote[state="error"] {
    color: #b42318;
    font-weight: 600;
}
#fieldNote[state="ok"] {
    color: #067647;
    font-weight: 600;
}
#fieldNote[state="weak"] {
    color: #b45309;
    font-weight: 600;
}
#cardTitle {
    font-size: 12pt;
    font-weight: 700;
    color: #0f172a;
}
#card, #resultCard {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 12px;
}
#modeToggle {
    background-color: #e8eef6;
    border: 1px solid #d8e0ea;
    border-radius: 10px;
    padding: 3px;
}
QPushButton#modeLeft, QPushButton#modeRight {
    border: none;
    background: transparent;
    padding: 9px 24px;
    border-radius: 7px;
    color: #64748b;
    font-weight: 700;
    font-size: 10.5pt;
}
QPushButton#modeLeft:hover, QPushButton#modeRight:hover {
    color: #1d4ed8;
}
QPushButton#modeLeft:checked, QPushButton#modeRight:checked {
    background-color: #2563eb;
    color: #ffffff;
}
QPushButton#checkToggle {
    text-align: left;
    background-color: #f8fafc;
    border: 1px solid #d8e0ea;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 10pt;
    font-weight: 600;
    color: #334155;
}
QPushButton#checkToggle:hover {
    border-color: #93c5fd;
    color: #1d4ed8;
}
QPushButton#checkToggle:disabled {
    background-color: #f1f5f9;
    border-color: #e2e8f0;
    color: #94a3b8;
}
QPushButton#checkToggle:checked {
    background-color: #eff6ff;
    border-color: #60a5fa;
    color: #1d4ed8;
}
#dropZone {
    background-color: #f8fafc;
    border: 2px dashed #b8c5d4;
    border-radius: 12px;
    padding: 20px;
}
#dropZone[dragActive="true"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
#dropIcon {
    font-size: 25pt;
    font-weight: 300;
    color: #3b82f6;
}
#dropHint {
    font-size: 13pt;
    font-weight: 700;
    color: #0f172a;
}
#dropSub {
    font-size: 10pt;
    color: #64748b;
}
QPushButton#browseButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 18px;
    font-weight: 700;
    font-size: 10pt;
}
QPushButton#browseButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fileChip {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 9px;
}
#fileTypeBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border-radius: 5px;
    padding: 4px 6px;
    font-size: 7.5pt;
    font-weight: 800;
}
#fileChipName {
    font-weight: 700;
    font-size: 10.5pt;
    color: #172033;
}
#fileChipSize {
    color: #64748b;
    font-size: 9.5pt;
}
QToolButton#fileChipRemove {
    border: none;
    background: transparent;
    color: #64748b;
    font-weight: 700;
    font-size: 12pt;
    padding: 2px 8px;
}
QToolButton#fileChipRemove:hover {
    color: #b42318;
    background-color: #fef2f2;
}
QLineEdit, QComboBox, QPlainTextEdit {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 10pt;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QLineEdit:hover, QComboBox:hover, QPlainTextEdit:hover {
    border-color: #94a3b8;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
    border: 1.5px solid #3b82f6;
}
QLineEdit[readOnly="true"] {
    color: #475569;
    background-color: #f8fafc;
}
QComboBox::drop-down {
    border: none;
    width: 28px;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    selection-background-color: #dbeafe;
    selection-color: #1e3a8a;
    padding: 4px;
}
QToolButton#linkButton, QToolButton#linkButton:checked {
    border: none;
    background: transparent;
    color: #2563eb;
    font-weight: 600;
    padding: 0px;
}
QToolButton#linkButton:hover {
    color: #1d4ed8;
    text-decoration: underline;
}
QToolButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 10pt;
}
QToolButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
}
QToolButton:checked {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fingerprint {
    font-family: "Cascadia Mono", "SFMono-Regular", "Consolas", "Noto Sans Mono", monospace;
    font-size: 9pt;
    color: #64748b;
}
#fingerprint[state="ok"] {
    color: #0f766e;
}
#fingerprint[state="error"] {
    color: #b42318;
}
QPushButton#primaryButton {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
    border-radius: 9px;
    padding: 13px;
    font-size: 11.5pt;
    font-weight: 700;
    margin-top: 6px;
}
QPushButton#primaryButton:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
    color: #ffffff;
}
QPushButton#primaryButton:pressed {
    background-color: #1e40af;
    border-color: #1e40af;
}
QPushButton#primaryButton:disabled {
    background-color: #e2e8f0;
    border-color: #e2e8f0;
    color: #94a3b8;
}
QProgressBar {
    background-color: #dbe3ec;
    border: none;
    border-radius: 4px;
    height: 8px;
    color: transparent;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
#statusStrip {
    border-radius: 10px;
    padding: 2px;
}
#statusStrip[state="success"] {
    background-color: #ecfdf5;
    border: 1px solid #a7f3d0;
}
#statusStrip[state="error"] {
    background-color: #fef2f2;
    border: 1px solid #fecaca;
}
#statusTitle {
    font-weight: 700;
    font-size: 11.5pt;
    color: #0f172a;
}
#statusStrip[state="success"] #statusTitle {
    color: #047857;
}
#statusStrip[state="error"] #statusTitle {
    color: #b42318;
}
#statusDetail {
    color: #475569;
    font-size: 9.5pt;
}
QPushButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 14px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #f8fbff;
}
QPushButton:pressed {
    background-color: #eff6ff;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background-color: #f4f7fb;
}
QScrollBar:vertical {
    background: transparent;
    width: 20px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #b8c5d4;
    border-radius: 9px;
    min-height: 36px;
}
QScrollBar::handle:vertical:hover {
    background: #94a3b8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 20px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #b8c5d4;
    border-radius: 9px;
    min-width: 36px;
}
QScrollBar::handle:horizontal:hover {
    background: #94a3b8;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
#card QLabel#previewCount {
    font-size: 15pt;
    font-weight: 700;
    color: #1d4ed8;
}
#card QLabel#cameraPreview {
    background-color: #0f172a;
    color: #94a3b8;
    border-radius: 10px;
}
QDialog#slideshow, QDialog#slideshow QLabel {
    background-color: #ffffff;
}
#slideCaption {
    font-size: 14pt;
    font-weight: 700;
    color: #334155;
}
QComboBox {
    min-height: 20px;
}
#card QLabel#dropZone {
    border: 2px dashed #94a3b8;
    border-radius: 10px;
    color: #64748b;
    background-color: #f8fafc;
    padding: 12px;
}
#card QLabel#dropZone[state="active"] {
    border-color: #2563eb;
    color: #1d4ed8;
    background-color: #eff6ff;
}
QLineEdit[state="drop"], QPlainTextEdit[state="drop"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
#card QLabel, #card QCheckBox, QWidget#cardPage, QWidget#cardPage QLabel {
    background: transparent;
}
QCheckBox {
    font-size: 10pt;
    color: #334155;
    spacing: 8px;
    padding: 4px 0px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1.5px solid #94a3b8;
    border-radius: 4px;
    background-color: #ffffff;
}
QCheckBox::indicator:hover {
    border-color: #3b82f6;
}
QCheckBox::indicator:checked {
    background-color: #2563eb;
    border-color: #2563eb;
}
"""


def main():
    app = QApplication(sys.argv)
    base_font = QFont('Segoe UI', 10)
    base_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    app.setFont(base_font)
    app.setStyleSheet(APP_STYLESHEET)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
