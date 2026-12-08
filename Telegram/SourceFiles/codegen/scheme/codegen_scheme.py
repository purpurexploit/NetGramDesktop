'''
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
'''
import glob, re, binascii, os, sys

sys.dont_write_bytecode = True
scriptPath = os.path.dirname(os.path.realpath(__file__))
sys.path.append(scriptPath + '/../../../lib_tl/tl')
from generate_tl import generate

generate({
  'namespaces': {
    'creator': 'MTP::details',
  },
  'prefixes': {
    'type': 'MTP',
    'data': 'MTPD',
    'id': 'mtpc',
    'construct': 'MTP_',
  },
  'types': {
    'prime': 'mtpPrime',
    'typeId': 'mtpTypeId',
    'buffer': 'mtpBuffer',
  },
  'sections': [
    'read-write',
  ],

  # define some checked flag conversions
  # the key flag type should be a subset of the value flag type
  # with exact the same names, then the key flag can be implicitly
  # casted to the value flag type
  'flagInheritance': {
    'messageService': 'message',
    'updateShortMessage': 'message',
    'updateShortChatMessage': 'message',
    'updateShortSentMessage': 'message',
    'replyKeyboardHide': 'replyKeyboardMarkup',
    'replyKeyboardForceReply': 'replyKeyboardMarkup',
    'inputPeerNotifySettings': 'peerNotifySettings',
    'peerNotifySettings': 'inputPeerNotifySettings',
    'channelForbidden': 'channel',
    'dialogFolder': 'dialog',
    'dialogCommunity': 'dialog',
  },

  'typeIdExceptions': [
    'channel#1c32b11c',
    'message#95ef6f2b',
    'user#31774388',
    'channel#c88974ac',
    'ipPortSecret#37982646',
    'accessPointRule#4679b65f',
    'help.configSimple#5a592a6c',
    'messageReplies#81834865',
    'netgram.e2eKey#4e47e001',
    'netgram.getE2eKeys#4e47e003',
    'netgram.keySyncRequest#4e47e050',
    'netgram.keySyncWaiting#4e47e052',
    'netgram.keySyncApproved#4e47e053',
    'netgram.keySyncUnavailable#4e47e054',
    'netgram.requestKeySync#4e47e055',
    'netgram.getKeySync#4e47e059',
    'netgram.keyEscrow#4e47e013',
    'netgram.keyEscrowEmpty#4e47e014',
    'netgram.getKeyEscrowArchive#4e47e05a',
  ],

  'renamedTypes': {
    'passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow': 'passwordKdfAlgoModPow',
   },

  'skip': [
    'int ? = Int;',
    'long ? = Long;',
    'double ? = Double;',
    'string ? = String;',

    'vector {t:Type} # [ t ] = Vector t;',

    'int128 4*[ int ] = Int128;',
    'int256 8*[ int ] = Int256;',

    'vector#1cb5c415 {t:Type} # [ t ] = Vector t;',
  ],
  'builtin': [
    'int',
    'long',
    'double',
    'string',
    'bytes',
    'int128',
    'int256',
  ],
  'builtinTemplates': [
    'vector',
    'flags',
  ],
  'synonyms': {
    'bytes': 'string',
  },
  'builtinInclude': 'mtproto/core_types.h',
  'optimizeSingleData': True,

  'dumpToText': {
    'include': 'mtproto/details/mtproto_dump_to_text.h',
  },

})

# Keep compatibility in the generated implementation so a wire-only fix
# doesn't rebuild every translation unit that includes the scheme header.
from pathlib import Path

output = Path(next(arg[2:] for arg in sys.argv[1:] if arg.startswith('-o')) + '.cpp')
source = output.read_text()
source = source.replace(
    '#include "' + output.with_suffix('.h').name + '"\n',
    '#include "' + output.with_suffix('.h').name + '"\n'
    '#include "netgram/netgram_legacy_markup.h"\n',
    1,
)
for name, legacy in [
    ('channelFull', '0xe4e0b29d'),
    ('draftMessage', '0x96eaa5eb'),
    ('messageActionStarGiftUnique', '0xe6c31522'),
]:
    anchor = f'\tcase mtpc_{name}: _type = cons; {{'
    assert source.count(anchor) == 1
    source = source.replace(
        anchor,
        f'\tcase {legacy}:\n\tcase mtpc_{name}: _type = mtpc_{name}; {{',
    )
anchor = 'bool MTPreplyMarkup::read(const mtpPrime *&from, const mtpPrime *end, mtpTypeId cons) {\n'
assert source.count(anchor) == 1
source = source.replace(anchor, anchor +
    '\tif (cons == 0x48a30254) {\n'
    '\t\treturn NetGram::ReadLegacyInlineMarkup(from, end, *this);\n'
    '\t}\n')
output.write_text(source)
