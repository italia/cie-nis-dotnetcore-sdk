
using PCSC;
using PCSC.Exceptions;
using PCSC.Monitoring;
using System;
using System.Diagnostics;

namespace CIE.NIS.SDK
{
    using CIE.NIS.SDK.Models;
    using Interfaces;    
    using Smartcard;
    using System.Threading.Tasks;

    public class SmartcardProcessor : ISmartcardEventHandlers, IDisposable
    {
        private readonly IContextFactory _contextFactory;
        private readonly IMonitorFactory _monitorFactory;
        private readonly Func<string, Nis> _readNis;
        private ISCardMonitor _monitor;
        private string[] _smartcardReaders = [];
        /// <summary>
        /// Raised for every error. Without a handler <see cref="Start"/> and <see cref="Stop"/> throw
        /// the original exception, while errors raised by the reader events, that run on a
        /// background thread, are written to <see cref="Trace"/>.
        /// </summary>
        public event EventHandler<Exception> OnException;
        public event EventHandler<string[]> OnListenerStarted;
        public event EventHandler<string[]> OnListenerStopped;
        public event EventHandler<string> OnSmartcardInserted;
        public event EventHandler<string> OnSmartcardRemoved;
        public event EventHandler<Nis> OnDataRead;
        private bool _disposed = false;
        private bool _stopped = true;

        public SmartcardProcessor()
            : this(ContextFactory.Instance, MonitorFactory.Instance, CIEOrchestrator.ReadNIS)
        {
        }
        internal SmartcardProcessor(IContextFactory contextFactory, IMonitorFactory monitorFactory, Func<string, Nis> readNis)
        {
            _contextFactory = contextFactory;
            _monitorFactory = monitorFactory;
            _readNis = readNis;
        }

        public void Start()
        {
            try
            {
                if(_stopped)
                {
                    using (var context = _contextFactory.Establish(SCardScope.System)) 
                    {
                        var smartcardReaders = context.GetReaders();
                        if (smartcardReaders.Length == 0)
                            throw new NullReferenceException("No smartcard reader plugged");

                        var monitor = _monitorFactory.Create(SCardScope.System);
                        try
                        {
                            monitor.CardInserted += SmartcardInserted;
                            monitor.CardRemoved += SmartcardRemoved;
                            monitor.MonitorException += MonitorFailed;
                            monitor.Start(smartcardReaders);
                        }
                        catch
                        {
                            monitor.Dispose();
                            throw;
                        }

                        _monitor = monitor;
                        _smartcardReaders = smartcardReaders;
                        _stopped = false;
                        OnListenerStarted?.Invoke(this, _smartcardReaders);
                    }  
                }                
            }
            catch (Exception ex)
            {
                if (OnException == null)
                    throw;
                OnException.Invoke(this, ex);
            }
        }
        public void Stop()
        {
            try
            {
                if(!_stopped)
                {   
                    _stopped = true;
                    _monitor.CardInserted -= SmartcardInserted;
                    _monitor.CardRemoved -= SmartcardRemoved;
                    _monitor.MonitorException -= MonitorFailed;
                    _monitor.Dispose();
                    OnListenerStopped?.Invoke(this, _smartcardReaders);
                }                
            }
            catch (Exception ex)
            {
                if (OnException == null)
                    throw;
                OnException.Invoke(this, ex);
            }
        }
        private void SmartcardInserted(object sender, CardStatusEventArgs e)
        {
            try
            {
                OnSmartcardInserted?.Invoke(this, e.ReaderName);
                var nis = _readNis(e.ReaderName);
                OnDataRead?.Invoke(this, nis);
            }
            catch(Exception ex)
            {
                ReportBackgroundError(ex);
            }

        }
        private void SmartcardRemoved(object sender, CardStatusEventArgs e)
        {
            try
            {
                OnSmartcardRemoved?.Invoke(this, e.ReaderName);
            }
            catch (Exception ex)
            {
                ReportBackgroundError(ex);
            }
        }
        // The monitor has stopped, for example because the reader was unplugged
        private void MonitorFailed(object sender, PCSCException ex)
        {
            ReportBackgroundError(ex);
        }
        // An exception that leaves the monitor thread would terminate the whole process
        private void ReportBackgroundError(Exception ex)
        {
            try
            {
                var handler = OnException;
                if (handler == null)
                    Trace.TraceError(ex.ToString());
                else
                    handler(this, ex);
            }
            catch (Exception handlerException)
            {
                Trace.TraceError(handlerException.ToString());
            }
        }
        
        ~SmartcardProcessor()
        {
            Dispose(false);
        }
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
        protected virtual void Dispose(bool disposing)
        {
            try
            {
                if (!_disposed)
                {
                    if (disposing)
                    {
                        //Cleanup managed objects                     
                        this.Stop();                                               
                    }
                    // Cleanup unmanaged objects
                }
                _disposed = true;
            }
            catch (Exception ex)
            {
                ReportBackgroundError(ex);
            }
        }
    }
}
