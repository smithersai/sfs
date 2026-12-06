import SfsFormal.Path

def main : IO Unit := do
  for i in [:16384] do
    let mut p := ""
    for j in [:7] do
      p := p.push (#['a', '.', '/', '\x00'][i / 4^j % 4]!)
    IO.print (if SfsPath.valid p then "1" else "0")
