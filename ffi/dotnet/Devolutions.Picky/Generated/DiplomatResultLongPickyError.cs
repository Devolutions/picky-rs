using System;
using System.Runtime.InteropServices;

namespace Devolutions.Picky.Raw;

using Devolutions.Picky;
using Devolutions.Picky.Diplomat;

[StructLayout(LayoutKind.Sequential)]
internal partial struct DiplomatResultLongPickyError
{
    [StructLayout(LayoutKind.Explicit)]
    private unsafe struct InnerUnion
    {
        [FieldOffset(0)] internal long ok;
        [FieldOffset(0)] internal PickyError* err;
    }

    private InnerUnion _inner;

    public DiplomatBool IsOk;
    public long Ok => IsOk ? _inner.ok : throw new InvalidOperationException("Result does not contain Ok value");
    public unsafe PickyError* Err => !IsOk ? _inner.err : throw new InvalidOperationException("Result does not contain Err value");

    internal static DiplomatResultLongPickyError FromOk(long ok) => new DiplomatResultLongPickyError
    {
        _inner = new InnerUnion { ok = ok },
        IsOk = true,
    };

    internal static unsafe DiplomatResultLongPickyError FromErr(PickyError* err) => new DiplomatResultLongPickyError
    {
        _inner = new InnerUnion { err = err },
        IsOk = false,
    };
}