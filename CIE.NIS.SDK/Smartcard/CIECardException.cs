using System;

namespace CIE.NIS.SDK.Smartcard
{
    /// <summary>
    /// The card answered a command with an unexpected status word or without the expected data.
    /// </summary>
    public class CIECardException : InvalidOperationException
    {
        /// <summary>Step that failed, for example "READ EF.SOD".</summary>
        public string Operation { get; }

        /// <summary>Status word (SW1 SW2) returned by the card.</summary>
        public int StatusWord { get; }

        public CIECardException(string operation, int statusWord, string detail = null)
            : base($"{operation} error. SW={statusWord:X4}: {detail ?? Describe(statusWord)}")
        {
            Operation = operation;
            StatusWord = statusWord;
        }

        private static string Describe(int statusWord)
        {
            switch (statusWord)
            {
                case 0x6700: return "wrong length";
                case 0x6982: return "security status not satisfied";
                case 0x6985: return "conditions of use not satisfied";
                case 0x6A82: return "file or application not found";
                case 0x6A86: return "incorrect parameters P1-P2";
                case 0x6A88: return "referenced key or data not found";
                case 0x6B00: return "wrong offset";
                case 0x6D00: return "instruction not supported";
                case 0x6E00: return "class not supported";
                default: return "unexpected status word";
            }
        }
    }
}
