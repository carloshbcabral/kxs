package fixture
typealias Message = String
fun checked(value: Int, message: Message) {
    if (value < 0) throw IllegalArgumentException(message)
}
