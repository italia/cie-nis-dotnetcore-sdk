using System;

namespace CIE.NIS.SDK.Smartcard
{
    /// <summary>
    /// The files have been read, but their content or the answer to the challenge cannot be verified.
    /// </summary>
    public class CIEVerificationException : Exception
    {
        /// <summary>What happened in each reading. It contains no data of the card holder.</summary>
        public string Diagnostics { get; }

        public CIEVerificationException(string message, string diagnostics, Exception innerException)
            : base($"{message} [{diagnostics}]", innerException)
        {
            Diagnostics = diagnostics;
        }
    }
}
