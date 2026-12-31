"""Explicit, bounded legacy AI triage adapters. No provider calls on ordinary scans."""
import os
from openai import OpenAI
from anthropic import Anthropic

OPENAI_DEFAULT="gpt-6-luna"
CLAUDE_DEFAULT="claude-sonnet-5-5"
MAX_CHUNKS=32
CHUNK_SIZE=4000

class AIInputError(ValueError): pass
class AIAnalysisError(RuntimeError): pass

def chunk_content(content, chunk_size=CHUNK_SIZE):
    if not isinstance(content,str) or not content or not 1<=chunk_size<=CHUNK_SIZE:
        raise AIInputError("No supported text content to analyze.")
    if len(content)>MAX_CHUNKS*chunk_size:
        raise AIInputError("File exceeds the AI triage size limit; review locally instead.")
    return [content[i:i+chunk_size] for i in range(0,len(content),chunk_size)]

def _model(env,default):
    name=os.getenv(env,default).strip()
    if not name or len(name)>120 or any(c.isspace() for c in name):
        raise AIInputError("Configured AI model identifier is invalid.")
    return name

def _check(chunks):
    if not chunks or len(chunks)>MAX_CHUNKS or any(not isinstance(c,str) or not c or len(c)>CHUNK_SIZE for c in chunks):
        raise AIInputError("AI triage input exceeds the supported size.")

def analyze_with_gpt(chunks, api_key, prompt):
    _check(chunks)
    model=_model("SHELLSWEEP_OPENAI_MODEL",OPENAI_DEFAULT)
    parts=[]
    try:
        with OpenAI(api_key=api_key,timeout=30.0,max_retries=1) as client:
            for chunk in chunks:
                response=client.chat.completions.create(model=model,
                    messages=[{"role":"system","content":prompt},{"role":"user","content":chunk}],
                    max_completion_tokens=2048,store=False)
                if not response.choices: raise AIAnalysisError("OpenAI returned no analysis.")
                choice=response.choices[0]
                content=choice.message.content
                if choice.finish_reason!="stop" or not isinstance(content,str) or not content.strip():
                    raise AIAnalysisError("OpenAI returned incomplete or unavailable analysis.")
                parts.append(content.strip())
    except AIAnalysisError: raise
    except Exception as exc: raise AIAnalysisError("OpenAI request failed; check the configured model, key, and provider availability.") from None
    return "\n\n".join(parts)

def analyze_with_claude(chunks, api_key, prompt):
    _check(chunks)
    model=_model("SHELLSWEEP_CLAUDE_MODEL",CLAUDE_DEFAULT)
    parts=[]
    try:
        with Anthropic(api_key=api_key,timeout=30.0,max_retries=1) as client:
            for chunk in chunks:
                response=client.messages.create(model=model,max_tokens=2048,system=prompt,
                    messages=[{"role":"user","content":chunk}])
                if response.stop_reason not in ("end_turn","stop_sequence"):
                    raise AIAnalysisError("Claude returned incomplete or unavailable analysis.")
                text="\n".join(b.text.strip() for b in response.content if b.type=="text" and isinstance(b.text,str) and b.text.strip())
                if not text:raise AIAnalysisError("Claude returned no text analysis.")
                parts.append(text)
    except AIAnalysisError:raise
    except Exception as exc:raise AIAnalysisError("Claude request failed; check the configured model, key, and provider availability.") from None
    return "\n\n".join(parts)
