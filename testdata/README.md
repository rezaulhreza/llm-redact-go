# Test corpus

`cases.json` is the shared test corpus for this package and for ports of it to
other languages. A port should run every case and produce the same text, the
same findings and the same block decision. The file holds no code, so a port
can read it with any JSON library.

## Fields

Every case has these fields.

- `name` is a unique description of the case. It is also the test name.
- `input` is one string, or an array of strings for a conversation. An array
  is passed to the turns call, one turn per element.
- `policy` is optional. It maps a kind to an action. The action is `mask`,
  `block`, `allow` or `audit`. Every kind that is not listed keeps the default,
  which is `mask`.
- `output` is the expected text. It is one string when `input` is one string,
  and an array when `input` is an array.
- `findings` lists the values that were found, in text order, with the kind and
  the label. The label is empty when the value was not masked. A blocked call
  records no findings, because it changes nothing.
- `blocked` is true when the call must return a blocked error. The output of a
  blocked call is empty and is not compared.

## Notes for a port

- A label is the upper case kind, an underscore and the number of the value
  within the conversation, inside square brackets. `[EMAIL_1]` is the first
  email address, and the same address keeps that label.
- The rules are case sensitive only where the case says so. Email addresses
  are matched in any case, and a label is always in capitals.
- Card numbers must pass the Luhn check and match a card brand. A number that
  fails the check must be left in the text, and so must an order number.
- Security codes, expiry dates, sort codes, account numbers, dates of birth
  and the national identifiers that need context are found only near a
  question or a context word. Without that, the number stays.

## Safety

Every value in the file is a published example or a made-up string. Do not add
a real card number, a real key or a real person's details.
