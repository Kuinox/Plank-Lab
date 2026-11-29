// The JIT copies a by-value struct argument passed on the stack using the stack-slot-rounded size,
// reading past the end of the source struct. Size 132 (= 4 mod 8): `mov ecx, 136; rep movsb`.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Size = 132)]
struct S132 { public int First; }

unsafe static class Program
{
    [DllImport("libc")] static extern nint mmap(nint addr, nuint len, int prot, int flags, int fd, nint off);
    [DllImport("libc")] static extern int mprotect(nint addr, nuint len, int prot);

    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Use(S132 s) => s.First;

    static void Main()
    {
        // Two pages, the second one inaccessible; the struct ends exactly at the boundary.
        nint m = mmap(0, 8192, 3 /*PROT_READ|PROT_WRITE*/, 0x22 /*MAP_PRIVATE|MAP_ANONYMOUS*/, -1, 0);
        mprotect(m + 4096, 4096, 0 /*PROT_NONE*/);
        S132* p = (S132*)(m + 4096 - sizeof(S132));

        Console.WriteLine(Use(*p));   // AccessViolationException: reads bytes 132..135
    }
}
