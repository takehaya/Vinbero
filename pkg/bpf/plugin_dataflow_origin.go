package bpf

import (
	"encoding/binary"
	"math/bits"

	"github.com/cilium/ebpf/asm"
)

type originFlags uint8

const (
	// originUnknown: the value may be anything, a pointer into a map included.
	// It is never set without originOther.
	originUnknown originFlags = 1 << iota
	// originOther: the value may be one that the other fields do not list: a
	// number, the context, a packet pointer, or a kernel object.
	originOther
	// originNumber: the value may be the number num. It is not set beside
	// originOther or originScalar, which cover it.
	originNumber
	// originScalar: the value may be a number that is not known. It is not
	// set beside originOther, which covers it. Unlike originOther it says
	// that the value is no address: the kernel lets no program read or write
	// memory through a number, so a value that is a pointer into a map or
	// the stack or such a number is resolved.
	originScalar
)

// originID names the value a register or slot holds. Two places of one state
// with the same name hold the same value: a copy keeps the name, and an
// instruction that makes a new value under a name takes it from all others.
// Names belong to one function. 0 is no name.
type originID int32

// origin is the set of things a value may be: a pointer into one of the maps in
// the bit set (the map itself or one of its values), a place in a stack frame,
// the address of one of the functions in code, and what flags say. The zero
// origin is no value at all: a register that is not initialised, which the
// kernel lets no program read, or a slot of a table that nothing was stored to.
type origin struct {
	maps  uint64
	code  uint64 // by the bits of pluginFlow.codeBits
	stack stackSet
	id    originID
	num   int64
	flags originFlags
}

var (
	otherValue   = origin{flags: originOther}
	unknownValue = origin{flags: originOther | originUnknown}
	scalarValue  = origin{flags: originScalar}
)

// number returns the origin of the constant n.
func number(n int64) origin {
	return origin{flags: originNumber, num: n}
}

// isNumber reports whether the value is known to be the number o.num.
func (o origin) isNumber() bool {
	return o.flags == originNumber && !o.points()
}

// points reports whether the value may be one of the pointers listed.
func (o origin) points() bool {
	return o.maps != 0 || o.code != 0 || o.stack != noStack
}

// resolved reports whether memory written through the value is known to be a
// map or the stack. A value that may also be the packet, the context or a
// number is not.
func (o origin) resolved() bool {
	return o.flags&originOther == 0 && (o.maps != 0 || o.stack != noStack)
}

func (o origin) unknown() bool { return o.flags&originUnknown != 0 }

// neverZero reports whether the value can only be one of the pointers listed,
// none of them the 0 of a failed lookup.
func (o origin) neverZero() bool { return o.flags == 0 && o.points() }

// maybeScalar reports whether the value may be something else than a pointer
// that is listed.
func (o origin) maybeScalar() bool { return o.flags != 0 || !o.points() }

// onlyStack reports whether memory written through the value can only be at one
// of the places listed. A number is no address the kernel lets a program use.
func (o origin) onlyStack() bool {
	return o.stack != noStack && o.maps == 0 && o.code == 0 && o.flags&originOther == 0
}

// unnamed returns the value as another function or a table of slots sees it.
func (o origin) unnamed() origin {
	o.id = 0
	return o
}

// pointers returns the part of the value that is a pointer, or may be one.
func (o origin) pointers() origin {
	return origin{maps: o.maps, code: o.code, stack: o.stack, flags: o.flags & originUnknown}
}

// equalTo returns what is left of the value where it compares equal to n. A
// value that is 0 is no pointer.
func (o origin) equalTo(n int64) origin {
	switch {
	case o == origin{}:
	case n == 0:
		o = origin{id: o.id, flags: originNumber}
	case o.unknown():
	case o.flags&(originOther|originScalar) != 0:
		o.flags, o.num = originNumber, n
	case o.num != n:
		return o.withoutNumber()
	}
	return o
}

// differentFrom returns what is left of the value where it is not n.
func (o origin) differentFrom(n int64) origin {
	if o.flags == originNumber && o.num == n {
		return o.withoutNumber()
	}
	return o
}

func (o origin) withoutNumber() origin {
	if !o.points() {
		return origin{}
	}
	o.flags, o.num = 0, 0
	return o
}

// union returns the origin of a value that is either o or p.
func (f *pluginFlow) union(o, p origin) origin {
	switch {
	case o == p || p == origin{}:
		return o
	case o == origin{}:
		return p
	}
	u := origin{
		maps:  o.maps | p.maps,
		code:  o.code | p.code,
		stack: f.stacks.union(o.stack, p.stack),
		flags: o.flags | p.flags,
	}
	if o.id == p.id {
		u.id = o.id
	}
	if o.flags&p.flags&originNumber != 0 && o.num != p.num {
		u.flags |= originScalar
	}
	switch {
	case u.flags&originOther != 0:
		u.flags &^= originNumber | originScalar
		return u
	case u.flags&originScalar != 0:
		u.flags &^= originNumber
		return u
	}
	u.num = o.num | p.num // at most one of them has a number, or they are equal
	return u
}

// grow unites value into o and reports whether that changed it.
func (f *pluginFlow) grow(o *origin, value origin) bool {
	u := f.union(*o, value)
	changed := u != *o
	*o = u
	return changed
}

// shift returns the value o plus the constant delta.
func (f *pluginFlow) shift(o origin, delta int64) origin {
	if delta == 0 {
		return o
	}
	o.id = 0
	o.stack = f.stacks.shift(o.stack, delta)
	if o.flags&originNumber != 0 {
		sum := number(o.num + delta)
		o.flags, o.num = sum.flags, sum.num
	}
	return o
}

// blur returns the value o plus a number that is not known.
func (f *pluginFlow) blur(o origin) origin {
	o = o.unnamed()
	o.stack = f.stacks.blur(o.stack)
	switch {
	case o.flags&(originOther|originUnknown) != 0:
		o.flags, o.num = o.flags&originUnknown|originOther, 0
	case o.flags != 0:
		o.flags, o.num = originScalar, 0
	}
	return o
}

// add returns the value o + p. Either can be the pointer. A failed lookup
// leaves a map's register as the number 0, and 0 plus a pointer is that pointer.
func (f *pluginFlow) add(o, p origin) origin {
	switch {
	case p.isNumber():
		return f.shift(o, p.num)
	case o.isNumber():
		return f.shift(p, o.num)
	}
	sum := f.blur(f.union(o.pointers(), p.pointers()))
	switch {
	case !o.maybeScalar() || !p.maybeScalar():
	case (o.flags|p.flags)&originOther != 0:
		sum = f.union(sum, otherValue)
	default:
		sum = f.union(sum, scalarValue)
	}
	return sum
}

// sub returns the value o - p. A pointer minus a number is still that pointer,
// and a pointer minus a pointer is a number. What originOther covers may be the
// context or a packet pointer, and o minus one of them is a number too, so it
// is no address either way.
func (f *pluginFlow) sub(o, p origin) origin {
	switch {
	case p.isNumber():
		return f.shift(o, -p.num)
	case !p.maybeScalar():
		return scalarValue
	case !p.points() && p.flags&originOther == 0:
		return f.blur(o)
	}
	return f.union(scalarValue, f.blur(o))
}

// compareNumbers evaluates the condition of the jump in for the operands a and
// b. ok is false when the operator is not known.
func compareNumbers(in *asm.Instruction, a, b int64) (taken, ok bool) {
	x, y := a, b
	if in.OpCode.Class() == asm.Jump32Class {
		x, y = int64(int32(a)), int64(int32(b))
	}
	ux, uy := uint64(x), uint64(y)
	if in.OpCode.Class() == asm.Jump32Class {
		ux, uy = uint64(uint32(a)), uint64(uint32(b))
	}
	switch in.OpCode.JumpOp() {
	case asm.JEq:
		return ux == uy, true
	case asm.JNE:
		return ux != uy, true
	case asm.JGT:
		return ux > uy, true
	case asm.JGE:
		return ux >= uy, true
	case asm.JLT:
		return ux < uy, true
	case asm.JLE:
		return ux <= uy, true
	case asm.JSet:
		return ux&uy != 0, true
	case asm.JSGT:
		return x > y, true
	case asm.JSGE:
		return x >= y, true
	case asm.JSLT:
		return x < y, true
	case asm.JSLE:
		return x <= y, true
	}
	return false, false
}

// foldNumbers returns the result of the ALU instruction in on the numbers a
// (the destination) and b, as the kernel computes it: a 32-bit operation works
// on the low halves and clears the high one, a division by 0 gives 0 and a
// modulo by 0 keeps a. A shift by the width or more gives a number that is not
// known, and so does an operation not listed: the signed division and modulo
// and the sign-extending movs, which cilium/ebpf decodes as asm.SDiv, asm.SMod
// and asm.MovSX8/16/32. A byte swap has one operand (swapNumber).
func foldNumbers(in *asm.Instruction, a, b int64) origin {
	narrow := in.OpCode.Class() == asm.ALUClass
	x, y, width := uint64(a), uint64(b), uint64(64)
	if narrow {
		x, y, width = uint64(uint32(a)), uint64(uint32(b)), 32
	}
	var r uint64
	switch op := in.OpCode.ALUOp(); op {
	case asm.Add:
		r = x + y
	case asm.Sub:
		r = x - y
	case asm.Mul:
		r = x * y
	case asm.Or:
		r = x | y
	case asm.And:
		r = x & y
	case asm.Xor:
		r = x ^ y
	case asm.Neg:
		r = -x
	case asm.LSh, asm.RSh, asm.ArSh:
		if y >= width {
			return scalarValue
		}
		r = shiftNumber(op, x, y, narrow)
	case asm.Div, asm.Mod:
		if in.Offset != 0 {
			return scalarValue
		}
		r = divideNumber(op, x, y)
	default:
		return scalarValue
	}
	if narrow {
		r = uint64(uint32(r))
	}
	return number(int64(r))
}

// hostLittleEndian is the byte order the kernel runs a plugin in.
var hostLittleEndian = binary.NativeEndian.Uint16([]byte{1, 0}) == 1

// swapNumber returns what the byte-order instruction in (asm.Swap, in.Constant
// bits wide) makes of the value o. A conversion to the host's byte order only
// cuts the number to the width; one to the other order, and the unconditional
// swap of an ALU64 instruction, also reverse its bytes. An instruction with a
// CO-RE relocation is not folded, because the loader may rewrite or poison it.
// Whatever o was, the result is a number.
func swapNumber(in *asm.Instruction, o origin) origin {
	if !o.isNumber() || relocated(in) {
		return scalarValue
	}
	x := uint64(o.num)
	toBig := in.OpCode.Endianness() == asm.BE
	reverse := in.OpCode.Class() == asm.ALU64Class || toBig == hostLittleEndian
	switch in.Constant {
	case 16:
		x = uint64(uint16(x))
		if reverse {
			x = uint64(bits.ReverseBytes16(uint16(x)))
		}
	case 32:
		x = uint64(uint32(x))
		if reverse {
			x = uint64(bits.ReverseBytes32(uint32(x)))
		}
	case 64:
		if reverse {
			x = bits.ReverseBytes64(x)
		}
	default:
		return scalarValue
	}
	return number(int64(x))
}

func shiftNumber(op asm.ALUOp, x, y uint64, narrow bool) uint64 {
	switch {
	case op == asm.LSh:
		return x << y
	case op == asm.RSh:
		return x >> y
	case narrow:
		return uint64(uint32(int32(uint32(x)) >> y))
	}
	return uint64(int64(x) >> y)
}

func divideNumber(op asm.ALUOp, x, y uint64) uint64 {
	switch {
	case y == 0 && op == asm.Div:
		return 0
	case y == 0:
		return x
	case op == asm.Div:
		return x / y
	}
	return x % y
}
