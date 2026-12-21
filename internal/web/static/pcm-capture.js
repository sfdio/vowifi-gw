// The context resamples the microphone to the active socket rate. Timestamp each render
// quantum so that a busy UI thread can discard stale microphone samples.
class PCMCapture extends AudioWorkletProcessor {
  process(inputs) {
    const samples = inputs[0]?.[0];
    if (samples?.length) this.port.postMessage({ samples, at: currentTime });
    return true; // output stays silent, so there is no local mic feedback
  }
}
registerProcessor("vowifid-pcm", PCMCapture);
