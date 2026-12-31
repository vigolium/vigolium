package anomaly

func getBodyStart(response []byte) int {
	i := 0
	newlinesSeen := 0
	for i < len(response) {
		x := response[i]
		if x == '\n' {
			newlinesSeen++
		} else if x != '\r' {
			newlinesSeen = 0
		}

		if newlinesSeen == 2 {
			i++
			break
		}
		i++
	}

	return i
}
