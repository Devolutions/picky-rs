using System;
using System.Runtime.InteropServices;

namespace Devolutions.Picky.Raw;

using Devolutions.Picky;
using Devolutions.Picky.Diplomat;

[StructLayout(LayoutKind.Sequential)]
internal partial struct DiplomatResultPkcs12CryptoContextPickyError
{
    [StructLayout(LayoutKind.Explicit)]
    private unsafe struct InnerUnion
    {
        [FieldOffset(0)] internal Pkcs12CryptoContext* ok;
        [FieldOffset(0)] internal PickyError* err;
    }

    private InnerUnion _inner;

    public DiplomatBool IsOk;
    public unsafe Pkcs12CryptoContext* Ok => IsOk ? _inner.ok : throw new InvalidOperationException("Result does not contain Ok value");
    public unsafe PickyError* Err => !IsOk ? _inner.err : throw new InvalidOperationException("Result does not contain Err value");

    internal static unsafe DiplomatResultPkcs12CryptoContextPickyError FromOk(Pkcs12CryptoContext* ok) => new DiplomatResultPkcs12CryptoContextPickyError
    {
        _inner = new InnerUnion { ok = ok },
        IsOk = true,
    };

    internal static unsafe DiplomatResultPkcs12CryptoContextPickyError FromErr(PickyError* err) => new DiplomatResultPkcs12CryptoContextPickyError
    {
        _inner = new InnerUnion { err = err },
        IsOk = false,
    };
}