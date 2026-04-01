import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mosh_dart/mosh_pb.dart';
import 'package:mosh_dart/mosh_transport.dart';
import 'package:mosh_dart/ocb.dart';

void main(List<String> args) async {
  if (args.length != 3) {
    print('Usage: dart bin/fast_remote.dart <host> <port> <key>');
    exit(1);
  }

  final host = args[0];
  final port = int.parse(args[1]);
  var keyStr = args[2];
  while (keyStr.length % 4 != 0) keyStr += '=';
  final key = base64Decode(keyStr);

  final socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
  final ocb = AesOcb(key);
  final transport = MoshTransport.client(ocb);
  final addresses = await InternetAddress.lookup(host);
  final remoteAddr = addresses.first;

  void flush() {
    for (final dg in transport.tick()) {
      socket.send(dg, remoteAddr, port);
    }
  }

  // Listen.
  socket.listen((event) {
    if (event != RawSocketEvent.read) return;
    final dg = socket.receive();
    if (dg == null) return;
    try {
      final diff = transport.recv(Uint8List.fromList(dg.data));
      if (diff == null || diff.isEmpty) return;
      final instrs = unmarshalHostMessage(diff);
      for (final hi in instrs) {
        if (hi.hoststring != null && hi.hoststring!.isNotEmpty) {
          final text = utf8.decode(hi.hoststring!, allowMalformed: true);
          print('OUT: ${text.replaceAll('\x1b', '\\e').replaceAll('\r', '\\r').replaceAll('\n', '\\n')}');
        }
      }
    } catch (e) {
      print('ERR: $e');
    }
  });

  final ticker = Timer.periodic(const Duration(milliseconds: 20), (_) => flush());

  // Handshake.
  transport.forceNextSend();
  flush();
  transport.setPending(marshalUserMessage([UserInstruction(width: 80, height: 24)]));
  flush();

  print('Waiting for initial state...');
  await Future.delayed(const Duration(seconds: 3));

  // Simulate mobile app behavior with cumulative diffs + ack handling.
  final actions = <UserInstruction>[];
  int ackedActionCount = 0;
  int lastAcked = 0;
  final sentActionCounts = <int, int>{};

  void processAcks() {
    final acked = transport.ackedByRemote;
    if (acked > lastAcked) {
      lastAcked = acked;
      final count = sentActionCounts[acked];
      if (count != null && count > ackedActionCount) {
        ackedActionCount = count;
        sentActionCounts.removeWhere((k, _) => k <= acked);
        print('ACK: acked state $acked, ackedActionCount=$ackedActionCount');
      }
    }
  }

  void pushKey(String ch) {
    processAcks(); // update ackedActionCount before creating new diff
    actions.add(UserInstruction(keys: Uint8List.fromList(utf8.encode(ch))));
    final newActions = actions.sublist(ackedActionCount);
    transport.setPending(marshalUserMessage(newActions));
    sentActionCounts[transport.nextSentNum] = actions.length;
    print('PUSH: "${ch.replaceAll('\r', '\\r')}" totalActions=${actions.length} ackedCount=$ackedActionCount newCount=${newActions.length} nextSentNum=${transport.nextSentNum}');
  }

  print('--- Fast typing "echo hello world" (with tick delays) ---');
  for (final ch in 'echo hello world\r'.split('')) {
    pushKey(ch);
    await Future.delayed(const Duration(milliseconds: 25)); // let tick fire
  }

  print('Waiting for response...');
  await Future.delayed(const Duration(seconds: 5));

  print('\n--- Fast typing "ls -la" (with tick delays) ---');
  for (final ch in 'ls -la\r'.split('')) {
    pushKey(ch);
    await Future.delayed(const Duration(milliseconds: 25));
  }

  print('Waiting for response...');
  await Future.delayed(const Duration(seconds: 5));

  print('\nDone. ackedByRemote=${transport.ackedByRemote}, sentNum=${transport.sentNum}');
  ticker.cancel();
  socket.close();
  exit(0);
}
