import 'dart:io';
import 'dart:typed_data';

import 'mosh_fragment.dart';
import 'mosh_pb.dart';
import 'ocb.dart';

/// Direction bits in the 8-byte nonce header.
const _dirToServer = 0; // bit 63 = 0
const _dirToClient = 1 << 63; // bit 63 = 1
const _seqMask = (1 << 63) - 1;

/// Minimum wire datagram: 8 (nonce) + 16 (tag) = 24.
const minDatagram = 24;

/// MoshTransport implements the mosh SSP state machine.
///
/// Handles sequence numbering, acknowledgements, fragmentation,
/// and the encrypt/decrypt pipeline.
class MoshTransport {
  final AesOcb _ocb;
  final int _toRemote;
  final int _toLocal;

  // Outgoing SSP state.
  int _sentNum = 0;
  int _ackedNum = 0;
  Uint8List? _pendingDiff;

  // Incoming SSP state.
  int _recvNum = 0;
  int _recvAck = 0;
  int _throwawayNum = 0;

  // Crypto sequence (independent of SSP numbering).
  int _seqOut = 0;
  int _seqInMax = 0;
  bool _seqInMaxSet = false;

  // Timestamps.
  DateTime _lastSend = DateTime.now();
  DateTime _lastRecv = DateTime.now();
  int _lastTS = 0;

  // RTT estimation.
  Duration _srtt = Duration.zero;
  Duration _rttvar = Duration.zero;
  Duration _rto = const Duration(milliseconds: 1000);
  bool _rttInit = false;

  // Fragment assembler.
  final _assembler = FragmentAssembler();

  static const _minRTO = Duration(milliseconds: 250);
  static const _maxRTO = Duration(seconds: 10);

  MoshTransport._({
    required AesOcb ocb,
    required int toRemote,
    required int toLocal,
  })  : _ocb = ocb,
        _toRemote = toRemote,
        _toLocal = toLocal;

  /// Create a client-side transport (sends TO_SERVER, receives TO_CLIENT).
  factory MoshTransport.client(AesOcb ocb) {
    return MoshTransport._(
      ocb: ocb,
      toRemote: _dirToServer,
      toLocal: _dirToClient,
    );
  }

  /// Set the diff payload to send on the next tick.
  void setPending(Uint8List? diff) {
    _pendingDiff = diff;
  }

  /// Time since last received datagram.
  Duration get idleTime => DateTime.now().difference(_lastRecv);

  /// Produce outgoing wire datagrams. Returns empty list if nothing to send.
  List<Uint8List> tick() {
    final now = DateTime.now();

    final haveDiff = _pendingDiff != null && _pendingDiff!.isNotEmpty;
    final needAck = _recvNum > _recvAck;
    final expired = now.difference(_lastSend) >= _rto;

    if (!haveDiff && !needAck && !expired) return [];

    if (haveDiff) _sentNum++;

    final ti = TransportInstruction(
      protocolVersion: 2,
      oldNum: _ackedNum,
      newNum: _sentNum,
      ackNum: _recvNum,
      throwawayNum: _throwawayNum,
      diff: _pendingDiff,
    );
    _recvAck = _recvNum;
    _pendingDiff = null;

    final pbData = ti.marshal();
    final compressed = Uint8List.fromList(zlib.encode(pbData));
    final frags = fragmentize(_sentNum, compressed);

    final datagrams = <Uint8List>[];
    for (final f in frags) {
      datagrams.add(_encryptFragment(f, now));
    }

    _lastSend = now;
    return datagrams;
  }

  /// Process an incoming wire datagram.
  /// Returns the diff payload if a complete message was reassembled.
  Uint8List? recv(Uint8List wire) {
    if (wire.length < minDatagram) return null;

    final dirSeq = ByteData.sublistView(wire).getUint64(0);

    // Verify direction.
    final isFromRemote = (dirSeq & _dirToClient) == (_toLocal & _dirToClient);
    if (!isFromRemote) return null;

    final seq = dirSeq & _seqMask;
    if (_seqInMaxSet && seq <= _seqInMax) return null; // replay

    // Decrypt.
    final nonce = Uint8List(12);
    nonce.setRange(4, 12, Uint8List.sublistView(wire, 0, 8));
    final plaintext = _ocb.decrypt(nonce, Uint8List.sublistView(wire, 8));
    if (plaintext == null) return null;

    if (plaintext.length < 4) return null;
    final ptView = ByteData.sublistView(plaintext);
    final remoteTS = ptView.getUint16(0);
    final tsReply = ptView.getUint16(2);
    final payload = Uint8List.sublistView(plaintext, 4);

    _seqInMax = seq;
    _seqInMaxSet = true;
    _lastRecv = DateTime.now();
    _lastTS = remoteTS;

    if (tsReply != 0) _updateRTT(tsReply);

    // Parse fragment.
    if (payload.length < fragmentHeaderSize) return null;
    final frag = Fragment.unmarshal(payload);
    final msg = _assembler.add(frag);
    if (msg == null) return null;

    // Parse TransportInstruction.
    final decompressed = Uint8List.fromList(zlib.decode(msg));
    final ti = TransportInstruction.unmarshal(decompressed);

    if (ti.ackNum > _ackedNum) _ackedNum = ti.ackNum;
    if (ti.newNum > _recvNum) _recvNum = ti.newNum;
    if (ti.throwawayNum > _throwawayNum) _throwawayNum = ti.throwawayNum;

    return ti.diff;
  }

  Uint8List _encryptFragment(Fragment f, DateTime now) {
    _seqOut++;
    final seq = _seqOut;

    final dirSeq = _toRemote | (seq & _seqMask);
    final dirSeqBytes = Uint8List(8);
    ByteData.sublistView(dirSeqBytes).setUint64(0, dirSeq);

    final nonce = Uint8List(12);
    nonce.setRange(4, 12, dirSeqBytes);

    final fragWire = f.marshal();
    final ts = now.millisecondsSinceEpoch & 0xffff;
    final plaintext = Uint8List(4 + fragWire.length);
    final ptView = ByteData.sublistView(plaintext);
    ptView.setUint16(0, ts);
    ptView.setUint16(2, _lastTS);
    plaintext.setRange(4, plaintext.length, fragWire);

    final tagAndCT = _ocb.encrypt(nonce, plaintext);

    final wire = Uint8List(8 + tagAndCT.length);
    wire.setRange(0, 8, dirSeqBytes);
    wire.setRange(8, wire.length, tagAndCT);
    return wire;
  }

  void _updateRTT(int tsReply) {
    final now16 = DateTime.now().millisecondsSinceEpoch & 0xffff;
    var rttMS = now16 - tsReply;
    if (rttMS < 0) rttMS += 65536;
    if (rttMS > 30000) return;
    final rtt = Duration(milliseconds: rttMS);

    if (!_rttInit) {
      _srtt = rtt;
      _rttvar = _divDuration(rtt, 2);
      _rttInit = true;
    } else {
      var delta = _srtt - rtt;
      if (delta.isNegative) delta = -delta;
      _rttvar = _divDuration(_rttvar * 3 + delta, 4);
      _srtt = _divDuration(_srtt * 7 + rtt, 8);
    }

    _rto = _srtt + _rttvar * 4;
    if (_rto < _minRTO) _rto = _minRTO;
    if (_rto > _maxRTO) _rto = _maxRTO;
  }

  static Duration _divDuration(Duration d, int divisor) {
    return Duration(microseconds: d.inMicroseconds ~/ divisor);
  }
}
