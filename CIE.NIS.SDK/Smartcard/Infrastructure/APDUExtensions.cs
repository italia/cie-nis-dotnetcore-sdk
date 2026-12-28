using PCSC.Iso7816;

namespace CIE.NIS.SDK.Smartcard.Infrastructure
{
    internal static class APDUExtensions
    {
        public static bool IsSuccess(this Response self)
        {
            return self.SW1 == 0x90 && self.SW2 == 0x00;
        }
    }
}
