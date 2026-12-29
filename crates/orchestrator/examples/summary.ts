const event = inputs.envelope;
const words = await tools.word_count({ text: event.payload.text });
return { message: event.id, topic: event.topic, words };
