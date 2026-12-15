using System;
using System.Runtime.InteropServices;

namespace Devolutions.Picky.Raw;

using Devolutions.Picky;
using Devolutions.Picky.Diplomat;

[StructLayout(LayoutKind.Sequential)]
internal partial struct DiplomatResultVoidPickyError
{
    [StructLayout(LayoutKind.Explicit)]
    private unsafe struct InnerUnion
    {
        [FieldOffset(0)] internal PickyError* err;
    }

    private InnerUnion _inner;

    public DiplomatBool IsOk;
    public unsafe PickyError* Err => !IsOk ? _inner.err : throw new InvalidOperationException("Result does not contain Err value");

    internal static DiplomatResultVoidPickyError FromOk() => new DiplomatResultVoidPickyError
    {
        IsOk = true,
    };

    internal static unsafe DiplomatResultVoidPickyError FromErr(PickyError* err) => new DiplomatResultVoidPickyError
    {
        _inner = new InnerUnion { err = err },
        IsOk = false,
    };
}