using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Unicord.Universal.Voice
{
    /// <summary>
    /// P/Invoke wrapper over unicord_dave.dll (davey / OpenMLS).
    ///
    /// Every davey method takes <c>&amp;mut self</c>: the Rust side requires exclusive
    /// access, and the FFI turns the raw handle into that exclusive reference on whatever
    /// thread calls in. Unicord calls encrypt from the sender loop, decrypt from the
    /// receive loop, and the MLS handshake ops from the websocket thread, so every entry
    /// point here serialises on one lock. Unsynchronised concurrent calls are a data race
    /// in Rust: they corrupted the ratchet state (bursts of decrypt failures whenever the
    /// local user was transmitting) and faulted outright when a rebuild destroyed the
    /// handle mid-call.
    /// </summary>
    internal sealed class DaveNative : IDisposable
    {
        private const string Dll = "unicord_dave.dll";
        private readonly object _sync = new object();
        private IntPtr _handle;
        private bool _disposed;

        // How long a caller waited for the session lock, worst case since last read. The
        // sender loop encrypts while the receive loop decrypts, so if this is more than a
        // millisecond or two the two directions are fighting and inbound audio is arriving
        // in bursts.
        private static long _maxWaitMs;

        public static long TakeMaxWaitMs() => System.Threading.Interlocked.Exchange(ref _maxWaitMs, 0);

        private static void RecordWait(long waited)
        {
            while (true)
            {
                var current = System.Threading.Interlocked.Read(ref _maxWaitMs);
                if (waited <= current ||
                    System.Threading.Interlocked.CompareExchange(ref _maxWaitMs, waited, current) == current)
                    return;
            }
        }

        private void Enter()
        {
            if (System.Threading.Monitor.TryEnter(_sync))
                return;

            var watch = System.Diagnostics.Stopwatch.StartNew();
            System.Threading.Monitor.Enter(_sync);
            RecordWait(watch.ElapsedMilliseconds);
        }

        // Bound at first use rather than with [DllImport]: .NET Native turns a DllImport into a
        // static import, so a package whose unicord_dave.dll is missing or built for another
        // architecture (the ARM package carried the x64 one) could not start at all. Loaded
        // this way, the worst case is that voice encryption is unavailable.
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr CreateFn(ushort protocolVersion, ulong userId, ulong channelId);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void DestroyFn(IntPtr handle);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void FreeBufFn(IntPtr ptr, int len);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int SetExternalSenderFn(IntPtr handle, byte[] data, int len);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int CreateKeyPackageFn(IntPtr handle, out IntPtr outPtr, out int outLen);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int ProcessProposalsFn(IntPtr handle, byte opType, byte[] data, int len, ulong[] userIds, int userCount, out IntPtr outPtr, out int outLen);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int ProcessDataFn(IntPtr handle, byte[] data, int len);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int EncryptOpusFn(IntPtr handle, byte[] data, int len, out IntPtr outPtr, out int outLen);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int DecryptFn(IntPtr handle, ulong userId, byte[] data, int len, out IntPtr outPtr, out int outLen);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int IsReadyFn(IntPtr handle);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void SetPassthroughFn(IntPtr handle, int enabled, uint expiry);

        [DllImport("api-ms-win-core-libraryloader-l2-1-0.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadPackagedLibrary(string fileName, uint reserved);

        [DllImport("api-ms-win-core-libraryloader-l1-2-0.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string procName);

        private static readonly object _bindLock = new object();
        private static bool _bound;
        private static Exception _bindError;

        private static CreateFn dave_create;
        private static DestroyFn dave_destroy;
        private static FreeBufFn dave_free_buf;
        private static SetExternalSenderFn dave_set_external_sender;
        private static CreateKeyPackageFn dave_create_key_package;
        private static ProcessProposalsFn dave_process_proposals;
        private static ProcessDataFn dave_process_commit;
        private static ProcessDataFn dave_process_welcome;
        private static EncryptOpusFn dave_encrypt_opus;
        private static DecryptFn dave_decrypt;
        private static IsReadyFn dave_is_ready;
        private static SetPassthroughFn dave_set_passthrough;

        /// <summary>
        /// Whether unicord_dave.dll could be loaded for this device's architecture.
        /// </summary>
        public static bool IsAvailable
        {
            get
            {
                try { Bind(); return true; }
                catch { return false; }
            }
        }

        private static void Bind()
        {
            lock (_bindLock)
            {
                if (_bound)
                    return;
                if (_bindError != null)
                    throw new InvalidOperationException("DAVE voice encryption is unavailable on this device: " + _bindError.Message, _bindError);

                try
                {
                    var module = LoadPackagedLibrary(Dll, 0);
                    if (module == IntPtr.Zero)
                        throw new DllNotFoundException($"{Dll} could not be loaded (error {Marshal.GetLastWin32Error()}).");

                    T Get<T>(string name) where T : class
                    {
                        var address = GetProcAddress(module, name);
                        if (address == IntPtr.Zero)
                            throw new EntryPointNotFoundException($"{Dll} has no {name}.");
                        return Marshal.GetDelegateForFunctionPointer<T>(address);
                    }

                    dave_create = Get<CreateFn>("dave_create");
                    dave_destroy = Get<DestroyFn>("dave_destroy");
                    dave_free_buf = Get<FreeBufFn>("dave_free_buf");
                    dave_set_external_sender = Get<SetExternalSenderFn>("dave_set_external_sender");
                    dave_create_key_package = Get<CreateKeyPackageFn>("dave_create_key_package");
                    dave_process_proposals = Get<ProcessProposalsFn>("dave_process_proposals");
                    dave_process_commit = Get<ProcessDataFn>("dave_process_commit");
                    dave_process_welcome = Get<ProcessDataFn>("dave_process_welcome");
                    dave_encrypt_opus = Get<EncryptOpusFn>("dave_encrypt_opus");
                    dave_decrypt = Get<DecryptFn>("dave_decrypt");
                    dave_is_ready = Get<IsReadyFn>("dave_is_ready");
                    dave_set_passthrough = Get<SetPassthroughFn>("dave_set_passthrough");
                    _bound = true;
                }
                catch (Exception ex)
                {
                    _bindError = ex;
                    throw new InvalidOperationException("DAVE voice encryption is unavailable on this device: " + ex.Message, ex);
                }
            }
        }

        public DaveNative(ushort protocolVersion, ulong userId, ulong channelId)
        {
            Bind();
            _handle = dave_create(protocolVersion, userId, channelId);
            if (_handle == IntPtr.Zero)
                throw new InvalidOperationException("Failed to create DAVE session.");
        }

        public bool IsReady
        {
            get
            {
                lock (_sync)
                {
                    return !_disposed && dave_is_ready(_handle) != 0;
                }
            }
        }

        public void SetExternalSender(byte[] data)
        {
            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(DaveNative));
                if (dave_set_external_sender(_handle, data, data.Length) != 0)
                    throw new InvalidOperationException("DAVE set_external_sender failed.");
            }
        }

        public byte[] CreateKeyPackage()
        {
            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(DaveNative));
                if (dave_create_key_package(_handle, out var ptr, out var len) != 0)
                    throw new InvalidOperationException("DAVE create_key_package failed.");
                return TakeBuffer(ptr, len);
            }
        }

        public byte[] ProcessProposals(byte opType, byte[] data, ICollection<ulong> userIds)
        {
            ulong[] ids = null;
            var count = 0;
            if (userIds != null && userIds.Count > 0)
            {
                ids = new ulong[userIds.Count];
                userIds.CopyTo(ids, 0);
                count = ids.Length;
            }

            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(DaveNative));
                if (dave_process_proposals(_handle, opType, data, data.Length, ids, count, out var ptr, out var len) != 0)
                    throw new InvalidOperationException("DAVE process_proposals failed.");
                if (ptr == IntPtr.Zero || len <= 0)
                    return null;
                return TakeBuffer(ptr, len);
            }
        }

        public bool ProcessCommit(byte[] data)
        {
            lock (_sync)
            {
                return !_disposed && dave_process_commit(_handle, data, data.Length) == 0;
            }
        }

        public bool ProcessWelcome(byte[] data)
        {
            lock (_sync)
            {
                return !_disposed && dave_process_welcome(_handle, data, data.Length) == 0;
            }
        }

        public byte[] EncryptOpus(byte[] data)
        {
            if (data == null)
                return null;

            Enter();
            try
            {
                if (_disposed || dave_is_ready(_handle) == 0)
                    return null;
                if (dave_encrypt_opus(_handle, data, data.Length, out var ptr, out var len) != 0)
                    return null;
                return TakeBuffer(ptr, len);
            }
            finally
            {
                System.Threading.Monitor.Exit(_sync);
            }
        }

        public byte[] Decrypt(ulong userId, byte[] data)
        {
            if (data == null)
                return null;

            Enter();
            try
            {
                if (_disposed)
                    return null;
                if (dave_decrypt(_handle, userId, data, data.Length, out var ptr, out var len) != 0)
                    return null;
                return TakeBuffer(ptr, len);
            }
            finally
            {
                System.Threading.Monitor.Exit(_sync);
            }
        }

        public void SetPassthrough(bool enabled, uint expirySeconds = 10)
        {
            lock (_sync)
            {
                if (!_disposed)
                    dave_set_passthrough(_handle, enabled ? 1 : 0, expirySeconds);
            }
        }

        private static byte[] TakeBuffer(IntPtr ptr, int len)
        {
            if (ptr == IntPtr.Zero || len <= 0)
                return Array.Empty<byte>();
            var buffer = new byte[len];
            Marshal.Copy(ptr, buffer, 0, len);
            dave_free_buf(ptr, len);
            return buffer;
        }

        public void Dispose()
        {
            // Taking the lock means no other thread can be inside a native call on this
            // handle when it is destroyed; late callers see _disposed and back out.
            lock (_sync)
            {
                if (_disposed)
                    return;
                _disposed = true;
                if (_handle != IntPtr.Zero)
                {
                    dave_destroy(_handle);
                    _handle = IntPtr.Zero;
                }
            }
        }
    }
}
