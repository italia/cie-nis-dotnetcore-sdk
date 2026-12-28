using System.Text;

namespace CIE.NIS.SDK.Models
{
    public class Nis
    {
        public byte[] Data { get; set; }
        public string Code => Encoding.UTF8.GetString(Data);
        public bool IsValid { get; set; } = false;
        /// <summary>Why the NIS is not valid, null when it is.</summary>
        public string InvalidReason { get; set; }
        /// <summary>
        /// What happened in each reading, null when the first one was enough.
        /// It contains no data of the card holder.
        /// </summary>
        public string Diagnostics { get; set; }
        /// <summary>Answer To Reset: it identifies the chip model, not the card holder.</summary>
        public byte[] Atr { get; set; }
    }
}
