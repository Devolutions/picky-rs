using System;
using System.Runtime.InteropServices;

namespace Devolutions.Picky.Raw;

using Devolutions.Picky;
using Devolutions.Picky.Diplomat;

[StructLayout(LayoutKind.Sequential)]
internal partial struct DiplomatResultAuthenticodeSignaturePickyError
{
    [StructLayout(LayoutKind.Explicit)]
    private unsafe struct InnerUnion
    {
        [FieldOffset(0)] internal AuthenticodeSignature* ok;
        [FieldOffset(0)] internal PickyError* err;
    }

    private InnerUnion _inner;

    public DiplomatBool IsOk;
    public unsafe AuthenticodeSignature* Ok => IsOk ? _inner.ok : throw new InvalidOperationException("Result does not contain Ok value");
    public unsafe PickyError* Err => !IsOk ? _inner.err : throw new InvalidOperationException("Result does not contain Err value");

    internal static unsafe DiplomatResultAuthenticodeSignaturePickyError FromOk(AuthenticodeSignature* ok) => new DiplomatResultAuthenticodeSignaturePickyError
    {
        _inner = new InnerUnion { ok = ok },
        IsOk = true,
    };

    internal static unsafe DiplomatResultAuthenticodeSignaturePickyError FromErr(PickyError* err) => new DiplomatResultAuthenticodeSignaturePickyError
    {
        _inner = new InnerUnion { err = err },
        IsOk = false,
    };
}