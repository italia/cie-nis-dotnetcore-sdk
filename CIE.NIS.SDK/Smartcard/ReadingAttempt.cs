using System;
using System.Collections.Generic;
using System.Linq;

namespace CIE.NIS.SDK.Smartcard
{
    /// <summary>Files and outcome of one reading, to tell a transmission error from a card that is not valid.</summary>
    internal class ReadingAttempt
    {
        private const int MaxPositions = 12;

        public byte[] IdServizi { get; set; } = [];
        public byte[] Sod { get; set; } = [];
        public byte[] PublicKey { get; set; } = [];
        /// <summary>Each block has been read until two answers agreed.</summary>
        public bool Confirmed { get; set; }
        /// <summary>Blocks for which no two answers agreed.</summary>
        public int UnconfirmedBlocks { get; set; }
        public long Milliseconds { get; set; }
        // Position in the answer of the card -> how many times the byte was wrong
        private readonly SortedDictionary<int, int> _wrongPositions = new SortedDictionary<int, int>();
        private int _wrongAnswers;
        /// <summary>Null when the card has been verified.</summary>
        public string Error { get; set; }

        public void AddWrongAnswer(byte[] data, byte[] confirmed, int shift)
        {
            if (data.SequenceEqual(confirmed))
                return;
            _wrongAnswers++;
            for (var i = 0; i < Math.Min(data.Length, confirmed.Length); i++)
                if (data[i] != confirmed[i])
                    _wrongPositions[shift + i] = _wrongPositions.GetValueOrDefault(shift + i) + 1;
        }

        /// <summary>The same bytes gave the same error: reading again is useless.</summary>
        public bool Repeats(ReadingAttempt other) =>
            Error == other.Error && IdServizi.SequenceEqual(other.IdServizi)
            && Sod.SequenceEqual(other.Sod) && PublicKey.SequenceEqual(other.PublicKey);

        /// <summary>Only lengths and positions: the content of the files is never included.</summary>
        public static string Describe(IReadOnlyList<ReadingAttempt> attempts)
        {
            var last = attempts[attempts.Count - 1];
            return string.Join("; ", attempts.Select((attempt, index) =>
            {
                var text = $"reading {index + 1}: {attempt.Error ?? "OK"}, SOD {attempt.Sod.Length} bytes, {attempt.Milliseconds} ms";
                if (attempt.Confirmed)
                    text += $", block by block: {attempt._wrongAnswers} wrong answers"
                        + (attempt._wrongPositions.Count == 0 ? "" : " at byte "
                            + string.Join(" ", attempt._wrongPositions.Take(MaxPositions).Select(p => $"{p.Key}(x{p.Value})")))
                        + (attempt.UnconfirmedBlocks == 0 ? "" : $", {attempt.UnconfirmedBlocks} blocks not confirmed");
                if (attempt == last)
                    return text;
                return text + Difference("NIS", attempt.IdServizi, last.IdServizi)
                    + Difference("SOD", attempt.Sod, last.Sod)
                    + Difference("public key", attempt.PublicKey, last.PublicKey);
            }));
        }

        private static string Difference(string name, byte[] data, byte[] reference)
        {
            // A file that has not been read cannot be compared
            if (data.Length == 0 || reference.Length == 0 || data.SequenceEqual(reference))
                return "";
            var common = Math.Min(data.Length, reference.Length);
            var positions = Enumerable.Range(0, common).Where(i => data[i] != reference[i]).ToList();
            return positions.Count == 0
                ? $", {name} length differs from the last reading"
                : $", {name} differs from the last reading in {positions.Count} bytes: "
                    // The XOR tells a single flipped bit from a replaced byte
                    + string.Join(" ", positions.Take(MaxPositions).Select(i => $"{i}(XOR {data[i] ^ reference[i]:X2})"));
        }
    }
}
