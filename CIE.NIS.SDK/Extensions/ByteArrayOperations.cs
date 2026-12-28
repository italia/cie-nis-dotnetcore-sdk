using System;
using System.Linq;
using System.Security.Cryptography;

namespace CIE.NIS.SDK.Extensions
{
    public static class ByteArrayOperations
    {
        public static byte[] Combine(params byte[][] arrays)
        {
            byte[] rv = new byte[arrays.Sum(a => a.Length)];
            int offset = 0;
            foreach (byte[] array in arrays)
            {
                Buffer.BlockCopy(array, 0, rv, offset, array.Length);
                offset += array.Length;
            }
            return rv;
        }
        public static byte[] GenerateRandomByteArray(int size)
        {
            //The challenge must be unpredictable, otherwise a recorded answer could be replayed
            return RandomNumberGenerator.GetBytes(size);
        }
    }
}
