using System;
using System.Runtime.InteropServices;

namespace Devolutions.Picky.Raw;

using Devolutions.Picky;
using Devolutions.Picky.Diplomat;

[StructLayout(LayoutKind.Sequential)]
internal partial struct DiplomatResultBoolPickyError
{
    [StructLayout(LayoutKind.Explicit)]
    private unsafe struct InnerUnion
    {
        [FieldOffset(0)] internal byte ok;
        [FieldOffset(0)] internal PickyError* err;
    }

    private InnerUnion _inner;

    public DiplomatBool IsOk;
    public bool Ok => IsOk ? _inner.ok != 0 : throw new InvalidOperationException("Result does not contain Ok value");
    public unsafe PickyError* Err => !IsOk ? _inner.err : throw new InvalidOperationException("Result does not contain Err value");

    internal static DiplomatResultBoolPickyError FromOk(bool ok) => new DiplomatResultBoolPickyError
    {
        _inner = new InnerUnion { ok = ok ? (byte)1 : (byte)0 },
        IsOk = true,
    };

    internal static unsafe DiplomatResultBoolPickyError FromErr(PickyError* err) => new DiplomatResultBoolPickyError
    {
        _inner = new InnerUnion { err = err },
        IsOk = false,
    };
}