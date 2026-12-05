package patch

import (
	"encoding/binary"
)

type syntheticExport struct {
	name    string
	funcRVA uint32
}

type syntheticFunc struct {
	begin uint32
	end   uint32
}

func buildTestPE64(text, rdata []byte, funcs []syntheticFunc, exports []syntheticExport) []byte {
	const (
		fileAlign = 0x200
		sectAlign = 0x1000
		peOff     = 0x80
		textRVA   = 0x1000
		rdataRVA  = 0x3000
		pdataRVA  = 0x5000
		textRaw   = 0x200
		rdataRaw  = 0x1200
		pdataRaw  = 0x2200
		totalSize = 0x2600
	)

	rdataBuf := make([]byte, 0x1000)
	copy(rdataBuf, rdata)

	var expDirRVA, expDirSize uint32
	if len(exports) > 0 {
		expOff := 0x800
		expDirRVA = rdataRVA + uint32(expOff)
		funcsOff := expOff + 40
		namesOff := funcsOff + len(exports)*4
		ordsOff := namesOff + len(exports)*4
		strOff := ordsOff + len(exports)*2

		binary.LittleEndian.PutUint32(rdataBuf[expOff+20:], uint32(len(exports)))
		binary.LittleEndian.PutUint32(rdataBuf[expOff+24:], uint32(len(exports)))
		binary.LittleEndian.PutUint32(rdataBuf[expOff+28:], rdataRVA+uint32(funcsOff))
		binary.LittleEndian.PutUint32(rdataBuf[expOff+32:], rdataRVA+uint32(namesOff))
		binary.LittleEndian.PutUint32(rdataBuf[expOff+36:], rdataRVA+uint32(ordsOff))

		curStr := strOff
		for i, exp := range exports {
			binary.LittleEndian.PutUint32(rdataBuf[funcsOff+i*4:], exp.funcRVA)
			binary.LittleEndian.PutUint32(rdataBuf[namesOff+i*4:], rdataRVA+uint32(curStr))
			binary.LittleEndian.PutUint16(rdataBuf[ordsOff+i*2:], uint16(i))
			copy(rdataBuf[curStr:], exp.name)
			curStr += len(exp.name) + 1
		}
		expDirSize = uint32(curStr - expOff)
	}

	pdataBuf := make([]byte, 0x400)
	for i, fn := range funcs {
		binary.LittleEndian.PutUint32(pdataBuf[i*12:], fn.begin)
		binary.LittleEndian.PutUint32(pdataBuf[i*12+4:], fn.end)
	}

	img := make([]byte, totalSize)
	img[0], img[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(img[0x3c:], peOff)

	copy(img[peOff:], []byte("PE\x00\x00"))
	fh := peOff + 4
	binary.LittleEndian.PutUint16(img[fh:], 0x8664)
	binary.LittleEndian.PutUint16(img[fh+2:], 3)
	binary.LittleEndian.PutUint16(img[fh+16:], 0xf0)
	binary.LittleEndian.PutUint16(img[fh+18:], 0x22)

	opt := fh + 20
	binary.LittleEndian.PutUint16(img[opt:], 0x20b)
	binary.LittleEndian.PutUint32(img[opt+32:], sectAlign)
	binary.LittleEndian.PutUint32(img[opt+36:], fileAlign)
	binary.LittleEndian.PutUint32(img[opt+56:], 0x6000)
	binary.LittleEndian.PutUint32(img[opt+60:], fileAlign)
	binary.LittleEndian.PutUint32(img[opt+108:], 16)
	binary.LittleEndian.PutUint32(img[opt+112:], expDirRVA)
	binary.LittleEndian.PutUint32(img[opt+116:], expDirSize)

	writeSec := func(idx int, name string, rva, rawOff, rawSize uint32, content []byte) {
		so := opt + 0xf0 + idx*40
		copy(img[so:so+8], name)
		binary.LittleEndian.PutUint32(img[so+8:], rawSize)
		binary.LittleEndian.PutUint32(img[so+12:], rva)
		binary.LittleEndian.PutUint32(img[so+16:], rawSize)
		binary.LittleEndian.PutUint32(img[so+20:], rawOff)
		copy(img[rawOff:], content)
	}
	writeSec(0, ".text", textRVA, textRaw, 0x1000, text)
	writeSec(1, ".rdata", rdataRVA, rdataRaw, 0x1000, rdataBuf)
	writeSec(2, ".pdata", pdataRVA, pdataRaw, 0x400, pdataBuf)
	return img
}

func putLEA(buf []byte, insnOff int, textBase, targetRVA uint32, rex, regModRM byte) {
	buf[insnOff] = rex
	buf[insnOff+1] = 0x8d
	buf[insnOff+2] = regModRM
	disp := int32(targetRVA) - int32(textBase+uint32(insnOff+7))
	binary.LittleEndian.PutUint32(buf[insnOff+3:insnOff+7], uint32(disp))
}
