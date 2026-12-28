using System;
using System.Collections.Generic;

namespace CIE.NIS.SDK.Interfaces
{
    using CIE.NIS.SDK.Models;
    using Smartcard;

    public interface ISmartcardEventHandlers : IProcessor
    {
        event EventHandler<string[]> OnListenerStarted;
        event EventHandler<string[]> OnListenerStopped;
        event EventHandler<string> OnSmartcardInserted;
        event EventHandler<string> OnSmartcardRemoved;
        event EventHandler<Nis> OnDataRead;        
        event EventHandler<Exception> OnException;
    }
}
