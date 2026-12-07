package redact

import "fmt"

// ExampleNewPolicy shows how to choose an action for one kind and leave the
// rest at the default.
func ExampleNewPolicy() {
	session := NewPolicy().
		Allow(Phone).
		Session()

	text, err := session.Text("Mail sam@example.com or call 07700 900123.")
	if err != nil {
		panic(err)
	}

	fmt.Println(text)
	// Output: Mail [EMAIL_1] or call 07700 900123.
}

// ExampleSession_Restore shows how a reply that repeats a label gets the
// value back.
func ExampleSession_Restore() {
	session := NewPolicy().Session()

	masked, err := session.Text("Mail sam@example.com.")
	if err != nil {
		panic(err)
	}

	fmt.Println(masked)
	fmt.Println(session.Restore("I sent it to [EMAIL_1]."))
	// Output:
	// Mail [EMAIL_1].
	// I sent it to sam@example.com.
}

// ExampleText shows the one-call form, which masks every kind.
func ExampleText() {
	fmt.Println(Text("Card 4111 1111 1111 1111, mail sam@example.com."))
	// Output: Card [CARD_NUMBER_1], mail [EMAIL_1].
}
